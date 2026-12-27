package statuslistcheck

import "net/http"

// UseTestClient reads the lists with client until the end of t. This file is
// not a _test.go one, so that the tests of other packages can call it.
func UseTestClient(t interface {
	Helper()
	Cleanup(func())
}, client *http.Client) {
	t.Helper()
	saved := httpClient
	httpClient = client
	t.Cleanup(func() { httpClient = saved })
}
