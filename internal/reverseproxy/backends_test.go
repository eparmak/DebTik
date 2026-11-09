package reverseproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRoundRobinBackendsAndKeepAlive(t *testing.T) {
	var a, b int
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { a++; _, _ = w.Write([]byte("a")) }))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { b++; _, _ = w.Write([]byte("b")) }))
	defer second.Close()
	h, err := NewProxyHandler(&Rule{Path: "/", TargetURL: first.URL, Backends: []Backend{{URL: first.URL, Enabled: true}, {URL: second.URL, Enabled: true}}, BalanceMode: "round_robin", KeepAlive: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"a", "b", "a", "b"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://proxy.test/", nil))
		if rec.Body.String() != want {
			t.Fatalf("got %q want %q", rec.Body.String(), want)
		}
	}
	if a != 2 || b != 2 {
		t.Fatalf("backend hits %d %d", a, b)
	}
}

func TestFailoverSkipsUnavailableBackend(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("healthy")) }))
	defer upstream.Close()
	h, err := NewProxyHandler(&Rule{Path: "/", TargetURL: "http://127.0.0.1:1", Backends: []Backend{{URL: "http://127.0.0.1:1", Enabled: true}, {URL: upstream.URL, Enabled: true}}, BalanceMode: "failover", KeepAlive: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://proxy.test/", nil))
	if rec.Code != 200 || rec.Body.String() != "healthy" {
		t.Fatalf("response %d %q", rec.Code, rec.Body.String())
	}
}
