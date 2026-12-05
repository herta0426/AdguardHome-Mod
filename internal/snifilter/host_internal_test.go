package snifilter

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSniffHost(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		data    string
		want    string
		wantErr error
	}{{
		name: "get",
		data: "GET /index.html HTTP/1.1\r\nHost: Example.ORG\r\nUser-Agent: x\r\n\r\n",
		want: "example.org",
	}, {
		name: "post_with_port",
		data: "POST /a HTTP/1.1\r\nUser-Agent: x\r\nhost: ads.example.com:8080\r\n\r\n",
		want: "ads.example.com",
	}, {
		name: "absolute_uri",
		data: "GET http://x.example/ HTTP/1.0\r\nHost: tracker.example\r\n\r\n",
		want: "tracker.example",
	}, {
		name: "ipv6_literal",
		data: "GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n",
		want: "[2001:db8::1]",
	}, {
		name: "no_host",
		data: "GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n",
		want:    "",
		wantErr: errNotHTTP,
	}, {
		name:    "not_http",
		data:    "\x16\x03\x01\x00\x95\x01\x00",
		wantErr: errNotHTTP,
	}, {
		name:    "empty",
		data:    "",
		wantErr: errNeedMore,
	}, {
		name:    "short",
		data:    "GE",
		wantErr: errNeedMore,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			host, err := sniffHost([]byte(tc.data))
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, host)
		})
	}
}

func TestSniffHostNeedMore(t *testing.T) {
	t.Parallel()

	const data = "GET / HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"

	// Every prefix that stops inside the Host header must ask for more data
	// instead of deciding that the request has no host.
	for i := range len(data) - len("\r\n\r\n") {
		host, err := sniffHost([]byte(data[:i]))
		if err == nil {
			assert.Equal(t, "ads.example.com", host)

			return
		}

		assert.ErrorIsf(t, err, errNeedMore, "prefix of length %d", i)
	}
}

func TestStripPort(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "example.org", stripPort("Example.ORG"))
	assert.Equal(t, "example.org", stripPort("Example.ORG:80"))
	assert.Equal(t, "[2001:db8::1]", stripPort("[2001:db8::1]:443"))
	assert.Equal(t, "2001:db8::1", stripPort("2001:db8::1"))
}
