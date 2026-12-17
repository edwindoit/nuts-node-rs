// Closed-loop loopback-only benchmark client. Each goroutine owns one TCP
// connection and has one request in flight. Validate every complete response.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type config struct {
	URL, Method, Body, ContentType, Expected string
	Connections, WarmupMS, MeasureMS         int
	FreshToken                               bool
	// Bodies replaces Body with a pool of distinct requests. The first
	// WarmupBodies are only used to warm up, so the others arrive unseen.
	Bodies       []string
	WarmupBodies int
	// Mode selects from the pool: "once" sends each body at most once, "zipf"
	// repeats a few bodies often and most rarely.
	Mode string
}
type sample struct {
	elapsed time.Duration
	counts  []uint32
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	var cfg config
	must(json.NewDecoder(io.LimitReader(os.Stdin, 256<<20)).Decode(&cfg))
	if len(cfg.Bodies) == 0 {
		cfg.Bodies = []string{cfg.Body}
	} else if cfg.WarmupBodies < 1 || cfg.WarmupBodies >= len(cfg.Bodies)-1 || (cfg.Mode != "once" && cfg.Mode != "zipf") {
		log.Fatal("invalid request pool")
	}
	req, err := http.NewRequest(cfg.Method, cfg.URL, nil)
	must(err)
	u := req.URL
	if u.Scheme != "http" || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") || u.Port() == "" || u.User != nil ||
		cfg.Expected == "" || cfg.Connections < 1 || cfg.Connections > 64 || cfg.WarmupMS < 0 || cfg.MeasureMS < 100 || cfg.MeasureMS > 300000 {
		log.Fatal("invalid loopback benchmark parameters")
	}
	req.Header.Set("Accept", "application/json")
	if cfg.ContentType != "" {
		req.Header.Set("Content-Type", cfg.ContentType)
	}
	var tokens sync.Map
	if cfg.FreshToken {
		req.Header.Set("Cache-Control", "no-cache")
	}
	requests := make([][]byte, len(cfg.Bodies))
	for i, body := range cfg.Bodies {
		one, err := http.NewRequest(cfg.Method, cfg.URL, strings.NewReader(body))
		must(err)
		one.Header = req.Header
		var wire bytes.Buffer
		must(one.Write(&wire))
		requests[i] = wire.Bytes()
	}
	warm, pool := requests, requests
	if cfg.WarmupBodies > 0 {
		warm, pool = requests[:cfg.WarmupBodies], requests[cfg.WarmupBodies:]
	}
	var next atomic.Int64
	marker := []byte(cfg.Expected)

	var ready sync.WaitGroup
	ready.Add(cfg.Connections)
	start := make(chan struct{})
	done := make(chan sample, cfg.Connections)
	var begin, stop time.Time
	// One bucket per microsecond. Refuse to publish clipped percentiles.
	const maxUS = 1_000_000
	for id := range cfg.Connections {
		go func() {
			conn, err := net.DialTimeout("tcp", "127.0.0.1:"+u.Port(), 3*time.Second)
			must(err)
			defer conn.Close()
			must(conn.SetDeadline(time.Now().Add(time.Duration(cfg.WarmupMS+cfg.MeasureMS)*time.Millisecond + 10*time.Second)))
			reader := bufio.NewReaderSize(conn, 16384)
			var body bytes.Buffer
			roundTrip := func(request []byte) {
				n, err := conn.Write(request)
				must(err)
				if n != len(request) {
					log.Fatal("short HTTP request")
				}
				res, err := http.ReadResponse(reader, req)
				must(err)
				body.Reset()
				_, err = io.Copy(&body, io.LimitReader(res.Body, 2<<20))
				must(err)
				must(res.Body.Close())
				if res.StatusCode != http.StatusOK || res.Close || body.Len() >= 2<<20 || !bytes.Contains(body.Bytes(), marker) {
					log.Fatalf("unexpected HTTP response, status %d, size %d, close %t", res.StatusCode, body.Len(), res.Close)
				}
				if cfg.FreshToken {
					// Verify every S2S request went through issuance. Store
					// only digests for the life of this one client process.
					var grant struct {
						AccessToken string `json:"access_token"`
						Type        string `json:"token_type"`
						Scope       string `json:"scope"`
						Kid         string `json:"dpop_kid"`
					}
					must(json.Unmarshal(body.Bytes(), &grant))
					if grant.Type != "DPoP" || grant.Scope != "jwt" || grant.AccessToken == "" || grant.Kid == "" {
						log.Fatal("invalid grant in the service token workload")
					}
					if _, seen := tokens.LoadOrStore(sha256.Sum256([]byte(grant.AccessToken)), struct{}{}); seen {
						log.Fatal("service token was reused")
					}
				}
			}
			histogram := make([]uint32, maxUS+1)
			warmEnd := time.Now().Add(time.Duration(cfg.WarmupMS) * time.Millisecond)
			for i := id; time.Now().Before(warmEnd); i++ {
				roundTrip(warm[i%len(warm)])
			}
			// pick returns nil when every body in the pool has been sent.
			pick := func() []byte { return pool[0] }
			switch cfg.Mode {
			case "once":
				pick = func() []byte {
					if i := next.Add(1) - 1; i < int64(len(pool)) {
						return pool[i]
					}
					return nil
				}
			case "zipf":
				zipf := rand.NewZipf(rand.New(rand.NewSource(int64(id))), 1.1, 1, uint64(len(pool)-1))
				pick = func() []byte { return pool[zipf.Uint64()] }
			}
			ready.Done()
			<-start
			t := time.Now()
			for t.Before(stop) {
				request := pick()
				if request == nil {
					break
				}
				roundTrip(request)
				end := time.Now()
				us := (end.Sub(t).Nanoseconds() + 999) / 1000
				histogram[min(us, maxUS)]++
				t = time.Now()
			}
			done <- sample{t.Sub(begin), histogram}
		}()
	}
	ready.Wait()
	begin = time.Now()
	stop = begin.Add(time.Duration(cfg.MeasureMS) * time.Millisecond)
	close(start)
	var elapsed time.Duration
	merged := make([]uint64, maxUS+1)
	var count uint64
	for range cfg.Connections {
		s := <-done
		elapsed = max(elapsed, s.elapsed)
		for us, n := range s.counts {
			merged[us] += uint64(n)
			count += uint64(n)
		}
	}
	if count == 0 {
		log.Fatal("no samples")
	}
	percentile := func(percent uint64) int {
		threshold := (count*percent + 99) / 100
		var cumulative uint64
		for us, n := range merged {
			cumulative += n
			if cumulative >= threshold && us < maxUS {
				return us
			}
		}
		log.Fatal("percentile exceeds histogram range")
		return -1
	}
	fmt.Printf("{\"count\":%d,\"seconds\":%.6f,\"rps\":%.3f,\"p50_us\":%d,\"p99_us\":%d,\"over_1s\":%d}\n",
		count, elapsed.Seconds(), float64(count)/elapsed.Seconds(), percentile(50), percentile(99), merged[maxUS])
}
