package backend

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// pypiUpstream is a fake index that, like pypi.org, redirects the slashless
// project path to its own host and serves PEP 691 JSON when asked for it.
func pypiUpstream(t *testing.T, gotAccept, gotPath *string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*gotAccept, *gotPath = r.Header.Get("Accept"), r.URL.Path
		if !strings.HasSuffix(r.URL.Path, "/") {
			http.Redirect(w, r, "https://upstream.invalid"+r.URL.Path+"/", http.StatusMovedPermanently)
			return
		}
		if r.URL.Path == "/simple/" {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("ROOT-INDEX"))
			return
		}
		w.Header().Set("Vary", "Accept, Accept-Encoding") // as pypi.org does
		w.Header().Set("Content-Type", simpleJSON)
		json.NewEncoder(w).Encode(simpleDoc{
			Meta: map[string]any{"api-version": "1.1"},
			Name: "requests",
			Files: []map[string]any{
				{
					"filename":        "requests-2.31.0-py3-none-any.whl",
					"url":             "https://files.example/a/requests-2.31.0-py3-none-any.whl",
					"hashes":          map[string]any{"sha256": "aaaa", "md5": "bbbb"},
					"requires-python": ">=3.7",
					"core-metadata":   map[string]any{"sha256": "cccc"},
					"yanked":          false,
				},
				{
					"filename": "requests-2.30.0.tar.gz",
					"url":      "https://files.example/a/requests-2.30.0.tar.gz",
					"hashes":   map[string]any{"blake2b": "dddd"},
					"yanked":   "broken <build>",
				},
				{
					"filename": "requests-2.99.0-py3-none-any.whl",
					"url":      "https://files.example/a/requests-2.99.0-py3-none-any.whl",
					"hashes":   map[string]any{"sha256": "eeee"},
				},
			},
			Versions: []string{"2.30.0", "2.31.0", "2.99.0"},
		})
	}))
}

func TestNegotiateListing(t *testing.T) {
	cases := []struct {
		accept []string
		want   string
	}{
		{nil, simpleLegacy},
		{[]string{"*/*"}, simpleLegacy},
		{[]string{"text/html"}, simpleLegacy}, // pip < 22.2
		{[]string{"application/vnd.pypi.simple.v1+html"}, simpleHTML},
		{[]string{"application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"}, simpleJSON}, // pip >= 22.2
		{[]string{"text/html;q=0.9, Application/Vnd.PyPI.Simple.v1+JSON ; Q=0.2"}, simpleLegacy},
		{[]string{"text/html", "application/vnd.pypi.simple.v1+json"}, simpleJSON}, // tie -> JSON
		{[]string{"application/vnd.pypi.simple.v1+json;q=0"}, simpleLegacy},
		{[]string{"application/vnd.pypi.simple.v1+json;q=bogus"}, simpleJSON},
	}
	for _, c := range cases {
		if got := negotiateListing(c.accept); got != c.want {
			t.Errorf("negotiateListing(%q) = %q, want %q", c.accept, got, c.want)
		}
	}
}

// pip before 22.2 (Ubuntu 22.04 ships 22.0.2) sends "Accept: text/html" and
// skips a JSON page, so the filtered listing must come back as PEP 503 HTML.
func TestPyPIServesHTMLToLegacyClients(t *testing.T) {
	var gotAccept, gotPath string
	upstream := pypiUpstream(t, &gotAccept, &gotPath)
	defer upstream.Close()
	b, err := NewPyPI(upstream.URL, &fakeGate{blocked: map[string]bool{"2.99.0": true}}, quietLog())
	if err != nil {
		t.Fatal(err)
	}

	for _, accept := range []string{"text/html", "application/vnd.pypi.simple.v1+html", ""} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/simple/requests/", nil)
		want := simpleLegacy
		if accept != "" {
			req.Header.Set("Accept", accept)
			want = accept
		}
		b.ServeHTTP(rec, req)

		if gotAccept != simpleJSON {
			t.Fatalf("upstream must always be asked for JSON, got Accept %q", gotAccept)
		}
		if ct := rec.Header().Get("Content-Type"); ct != want {
			t.Fatalf("Accept %q: Content-Type = %q, want %q", accept, ct, want)
		}
		if v := rec.Header().Values("Vary"); len(v) != 1 || v[0] != "Accept, Accept-Encoding" {
			t.Fatalf("upstream Vary should be kept as is, got %q", v)
		}
		if rec.Header().Get(headerVerdict) != "filtered" {
			t.Fatalf("listing should be marked filtered")
		}
		body := rec.Body.String()
		for _, wantLine := range []string{
			`<meta name="pypi:repository-version" content="1.1">`,
			`<a href="https://files.example/a/requests-2.31.0-py3-none-any.whl#sha256=aaaa" data-requires-python="&gt;=3.7" data-dist-info-metadata="sha256=cccc" data-core-metadata="sha256=cccc">requests-2.31.0-py3-none-any.whl</a>`,
			`<a href="https://files.example/a/requests-2.30.0.tar.gz#blake2b=dddd" data-yanked="broken &lt;build&gt;">requests-2.30.0.tar.gz</a>`,
		} {
			if !strings.Contains(body, wantLine) {
				t.Fatalf("Accept %q: HTML listing is missing\n  %s\ngot:\n%s", accept, wantLine, body)
			}
		}
		if strings.Contains(body, "2.99.0") {
			t.Fatalf("blocked version leaked into the HTML listing:\n%s", body)
		}
		if n := rec.Header().Get("Content-Length"); n != "" && n != itoa(len(body)) {
			t.Fatalf("Content-Length %s does not match body length %d", n, len(body))
		}
	}
}

// The slashless project path is served here, never redirected to upstream:
// following upstream's redirect would take the client around the gate.
func TestPyPIServesSlashlessPaths(t *testing.T) {
	var gotAccept, gotPath string
	upstream := pypiUpstream(t, &gotAccept, &gotPath)
	defer upstream.Close()
	b, _ := NewPyPI(upstream.URL, &fakeGate{blocked: map[string]bool{"2.99.0": true}}, quietLog())

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/simple/requests", nil)
	req.Header.Set("Accept", simpleJSON)
	b.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
		t.Fatalf("slashless project path: status %d, Location %q", rec.Code, rec.Header().Get("Location"))
	}
	if gotPath != "/simple/requests/" {
		t.Fatalf("upstream path = %q, want /simple/requests/", gotPath)
	}
	var doc simpleDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("bad json: %v\n%s", err, rec.Body.String())
	}
	if len(doc.Files) != 2 {
		t.Fatalf("slashless listing was not filtered: %+v", doc.Files)
	}
	if req.URL.Path != "/simple/requests" {
		t.Fatalf("the caller's request was mutated: %q", req.URL.Path)
	}

	rec = httptest.NewRecorder()
	b.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/simple", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ROOT-INDEX" {
		t.Fatalf("slashless root index: status %d body %q", rec.Code, rec.Body.String())
	}
}

func TestSimpleHTMLPageEdgeCases(t *testing.T) {
	page := string(simpleHTMLPage(simpleDoc{
		Name: `we"ird`,
		Files: []map[string]any{
			{"filename": "a-1.0.tar.gz", "url": "https://f/a-1.0.tar.gz", "yanked": true, "dist-info-metadata": true, "gpg-sig": true, "provenance": "https://f/prov"},
			{"filename": "a-1.1.tar.gz", "url": "https://f/a-1.1.tar.gz#sha256=keep", "hashes": map[string]any{"sha256": "other"}, "core-metadata": map[string]any{}},
			{"filename": "a-1.2.tar.gz", "url": "https://f/a-1.2.tar.gz", "hashes": map[string]any{}, "core-metadata": false},
			{"filename": "no-url-1.0.tar.gz"},
		},
	}))
	for _, want := range []string{
		`content="1.0"`,
		`<title>Links for we&#34;ird</title>`,
		`<a href="https://f/a-1.0.tar.gz" data-yanked="" data-dist-info-metadata="true" data-core-metadata="true" data-gpg-sig="true" data-provenance="https://f/prov">a-1.0.tar.gz</a>`,
		`<a href="https://f/a-1.1.tar.gz#sha256=keep" data-dist-info-metadata="true" data-core-metadata="true">a-1.1.tar.gz</a>`,
		`<a href="https://f/a-1.2.tar.gz">a-1.2.tar.gz</a>`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("page is missing\n  %s\ngot:\n%s", want, page)
		}
	}
	if strings.Contains(page, "no-url") {
		t.Fatalf("a file without a URL must not be listed:\n%s", page)
	}
}

// A project with no files still has to come back in the negotiated type.
func TestPyPIEmptyListingIsNegotiated(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", simpleJSON)
		w.Write([]byte(`{"meta":{"api-version":"1.0"},"name":"empty","files":[]}`))
	}))
	defer upstream.Close()
	b, _ := NewPyPI(upstream.URL, &fakeGate{}, quietLog())
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/simple/empty/", nil)
	req.Header.Set("Accept", "text/html")
	b.ServeHTTP(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "text/html" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if v := rec.Header().Values("Vary"); len(v) != 1 || v[0] != "Accept" {
		t.Fatalf("Vary = %q, want Accept", v)
	}
	if !strings.Contains(rec.Body.String(), "<h1>Links for empty</h1>") {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
