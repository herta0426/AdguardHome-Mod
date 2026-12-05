package snifilter

import (
	"bytes"
	"strings"

	"github.com/AdguardTeam/golibs/errors"
)

// errNotHTTP is returned when the data cannot be the beginning of an HTTP
// request head.
var errNotHTTP = errors.Error("not an http request")

// maxRequestHead is the largest request head the filter is willing to scan for
// the Host header.
const maxRequestHead = 8192

// httpMethods are the request methods the filter recognises as the beginning
// of an HTTP request.  The list is the one the plaintext web actually uses; a
// longer, unknown method is not worth a pattern match on every packet.
var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("HEAD "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
	[]byte("TRACE "),
}

// isHTTPRequestPayload returns true if b may begin the head of an HTTP request.
// It only compares the first bytes, so it is cheap enough for the packet gate.
func isHTTPRequestPayload(b []byte) (ok bool) {
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			return true
		}
	}

	return false
}

// sniffHost returns the host name of the HTTP request that begins with data.
// It returns [errNeedMore] if data is a valid beginning of a request head but
// the Host header is not fully present in it yet, and [errNotHTTP] if data
// cannot begin such a request.
func sniffHost(data []byte) (name string, err error) {
	if len(data) < 4 {
		return "", errNeedMore
	}

	if !isHTTPRequestPayload(data) {
		return "", errNotHTTP
	}

	lineEnd := bytes.Index(data, crlf)
	if lineEnd < 0 {
		if len(data) < maxRequestHead {
			return "", errNeedMore
		}

		return "", errNotHTTP
	}

	head := data[lineEnd+len(crlf):]
	for len(head) > 0 {
		if len(data)-len(head) > maxRequestHead {
			return "", errNotHTTP
		}

		idx := bytes.Index(head, crlf)
		if idx < 0 {
			if len(data) < maxRequestHead {
				return "", errNeedMore
			}

			return "", errNotHTTP
		}

		if idx == 0 {
			// The head ended without a Host header.
			return "", errNotHTTP
		}

		if host, ok := hostFromHeaderLine(head[:idx]); ok {
			return host, nil
		}

		head = head[idx+len(crlf):]
	}

	return "", errNeedMore
}

// crlf is the line terminator of the HTTP request head.
var crlf = []byte("\r\n")

// hostFromHeaderLine returns the value of the Host header if line is that
// header.  The value is lowercased and stripped of the port.
func hostFromHeaderLine(line []byte) (host string, ok bool) {
	const (
		hostName = "host"
	)

	if len(line) < len(hostName)+2 {
		return "", false
	}

	if !bytes.EqualFold(line[:len(hostName)], []byte(hostName)) {
		return "", false
	}

	rest := line[len(hostName):]
	if rest[0] != ':' {
		return "", false
	}

	value := strings.TrimSpace(string(rest[1:]))
	if value == "" {
		return "", false
	}

	return stripPort(value), true
}

// stripPort removes the port from an HTTP Host value.  An IPv6 literal keeps
// its brackets.
func stripPort(host string) (stripped string) {
	idx := strings.LastIndexByte(host, ':')
	if idx < 0 {
		return strings.ToLower(host)
	}

	if strings.IndexByte(host, '[') < 0 && strings.Count(host, ":") > 1 {
		// A bare IPv6 literal, not a host:port pair.
		return strings.ToLower(host)
	}

	for _, r := range host[idx+1:] {
		if r < '0' || r > '9' {
			return strings.ToLower(host)
		}
	}

	return strings.ToLower(host[:idx])
}
