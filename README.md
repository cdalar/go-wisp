# go-wisp

A [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) server in Go.
Wisp carries many TCP connections over one WebSocket, which is how
[v86](https://github.com/copy/v86), an x86 emulator in the browser, gives
the Linux it runs a network: v86 opens a stream for every TCP connection
the guest makes, and the server opens it on the internet.

go-wisp is built to be run in public: by default it only connects to public
addresses, checked after DNS, so a page using it can't reach the server's
own network, a cloud's metadata service, or anything else behind it.

## Run it

```bash
go install github.com/cdalar/go-wisp/cmd/wisp-server@latest
wisp-server -listen :8080 -origin example.com
```

and point v86 at it:

```js
new V86({
  // ...
  net_device: { type: "virtio", relay_url: "wisps://wisp.example.com/" },
});
```

In the guest, bring the interface up and ask v86's DHCP for an address:

```sh
ip link set eth0 up && udhcpc -i eth0
apk update && apk add curl   # Alpine, from its mirror
```

v86 resolves names itself, over DNS-over-HTTPS from the page, so the
server only sees addresses.

## Flags

| Flag | Default | |
|---|---|---|
| `-listen` | `:8080` | address to listen on |
| `-ports` | `80,443` | destination ports clients may connect to; `*` for any |
| `-origin` | | hosts of the pages that may connect (`example.com,localhost:3000`); `*` for any; empty allows only the server's own host |
| `-rate` | 2 MiB/s | bytes per second per connection, both directions; `0` for no limit |
| `-max-streams` | 64 | open streams per connection |
| `-max-conns-per-ip` | 4 | connections per client IP; `0` for no limit |
| `-ip-header` | | header with the client's IP behind a proxy (`CF-Connecting-IP`) |
| `-allow-private` | off | let clients reach private and loopback addresses: only for a server no one else can use |

With `WISP_TOKEN` set, the server requires the token as the URL's path,
`wss://wisp.example.com/<token>/` (a browser can't send headers on a
WebSocket).

Each stream is logged with its destination and the bytes it carried.

## As a library

`wisp.Server` is an `http.Handler`:

```go
s := &wisp.Server{
	Ports:          []uint16{80, 443},
	BytesPerSecond: 1 << 20,
	Authorize:      func(r *http.Request) bool { return validToken(r) },
}
http.Handle("/wisp/", s)
```

## What it speaks

Wisp v1, TCP streams. A v2 client falls back to v1 (the server's first
packet tells it to). UDP isn't supported: v86 doesn't send it, as it does
DNS over HTTPS.

## License

Apache 2.0
