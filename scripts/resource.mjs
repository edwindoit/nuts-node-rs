// Run the tag's original njs policy, supplying only its request adapter.
// Read both secrets from the suite's private directory, never argv.
import fs from 'node:fs/promises'
import assert from 'node:assert/strict'
const [source,base,host] = process.argv.slice(2)
assert.match(base, /^http:\/\/localhost:\d+$/)
const script = await fs.readFile(source)
const {default: policy} = await import('data:text/javascript;base64,'+script.toString('base64'))
const routes = new Map([
  ['/_oauth2_send_request', ['accesstoken/introspect','application/x-www-form-urlencoded']],
  ['/_dpop_send_request', ['dpop/validate','application/json']]
])
const secret = async f => (await fs.readFile('node-B/'+f+'.txt','utf8')).trim()
const headersIn = {host, Authorization:'DPoP '+await secret('accesstoken'), DPoP:await secret('dpop')}
await new Promise((resolve,reject) => policy.introspectAccessToken({
  headersIn, method:'GET', uri:'/resource',
  subrequest(path,{method,body},callback) {
    const [route,type] = routes.get(path)
    fetch(base+'/internal/auth/v2/'+route, {method,body,redirect:'error',
      headers:{'content-type':type},signal:AbortSignal.timeout(5000)})
      .then(async r=>callback({status:r.status,responseBody:await r.text()})).catch(reject)
  },
  return(status,text) {
    assert.ok(status===200||status===403, 'unexpected resource status')
    console.log(text)
    resolve()
  }
}))
