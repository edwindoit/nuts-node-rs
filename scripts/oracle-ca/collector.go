// An isolated OTLP HTTP receiver for the upstream shell checks. Project the
// received spans into the subset of Jaeger's query format used by util.sh.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	otlp "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
)

type Span struct {
	Operation string `json:"operationName"`
	Service   string `json:"processID"`
	ID        string `json:"spanID"`
	Parent    string `json:"parentID"`
}
type Trace struct {
	Processes map[string]map[string]string `json:"processes"`
	Spans     []Span                       `json:"spans"`
}

func main() {
	mux := http.NewServeMux()
	traces := map[string]*Trace{}
	var mu sync.Mutex
	mux.HandleFunc("POST /v1/traces", func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
		var req otlp.ExportTraceServiceRequest
		if err != nil || proto.Unmarshal(raw, &req) != nil {
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, rs := range req.ResourceSpans {
			name := ""
			for _, attr := range rs.GetResource().GetAttributes() {
				if attr.Key == "service.name" {
					name = attr.Value.GetStringValue()
				}
			}
			for _, ss := range rs.ScopeSpans {
				for _, span := range ss.Spans {
					id := hex.EncodeToString(span.TraceId)
					if traces[id] == nil {
						traces[id] = &Trace{Processes: map[string]map[string]string{}}
					}
					t := traces[id]
					t.Processes[name] = map[string]string{"serviceName": name}
					t.Spans = append(t.Spans, Span{span.Name, name, hex.EncodeToString(span.SpanId), hex.EncodeToString(span.ParentSpanId)})
				}
			}
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(200)
	})
	mux.HandleFunc("GET /api/traces/{id}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		found := []*Trace{}
		if t := traces[r.PathValue("id")]; t != nil {
			found = append(found, t)
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{"data": found}); err != nil {
			log.Print(err)
		}
	})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(listener.Addr())
	server := http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	log.Fatal(server.Serve(listener))
}
