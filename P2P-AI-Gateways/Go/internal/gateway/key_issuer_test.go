// key_issuer_test.go -- tests for the key_issuer role (key_issuer.go).
//
// Security exercised (NIST AC-6, AC-3; CWE-269, CWE-639, CWE-204, CWE-770): only an admin can make a
// key_issuer key; an issuer creates only user keys (a request for admin, monitor or key_issuer is 403)
// and they carry its id; it deletes only the user keys it created (anything else is 404, the same as
// an unknown id); every other route is 403, including key listing, PATCH, status and inference; the
// issued key works as a normal capped user key; the issuer's own rate limit holds; the issuer field
// survives a restart through the state file and is shared through Redis between replicas.
package gateway

import (
	"path/filepath"
	"testing"
)

// issuerKey creates a key_issuer key through the admin API and returns its id and secret.
func issuerKey(t *testing.T, e *env, name string) (string, string) {
	t.Helper()
	r := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": name, "role": "key_issuer"})
	mustStatus(t, r, 201, "create issuer")
	eq(t, r.json["role"], "key_issuer", "role")
	return r.json["id"].(string), r.json["key"].(string)
}

func TestKeyIssuerCreatesAndDeletesOnlyItsOwnUserKeys(t *testing.T) {
	e := setup(t, nil)
	issID, iss := issuerKey(t, e, "web-app")
	_, other := issuerKey(t, e, "other-app")

	// Creates a user key; the role is user whether asked for or left out, and the issuer is recorded.
	for _, body := range []Map{{"name": "web-user-1", "monthly_token_cap": 1000}, {"name": "web-user-2", "role": "user"}} {
		r := e.call("POST", "/v1/admin/keys", iss, body)
		mustStatus(t, r, 201, "issue user key")
		eq(t, r.json["role"], "user", "role user")
		eq(t, r.json["issuer"], issID, "issuer recorded")
	}
	made := e.call("POST", "/v1/admin/keys", iss, Map{"name": "web-user-3", "monthly_token_cap": 500})
	userID, userSecret := made.json["id"].(string), made.json["key"].(string)
	eq(t, made.json["monthly_cap"], float64(500), "cap kept")

	// SECURITY: no escalation through the create body (CWE-269).
	for _, role := range []string{"admin", "monitor", "key_issuer", "root", "ADMIN"} {
		mustStatus(t, e.call("POST", "/v1/admin/keys", iss, Map{"name": "x", "role": role}), 403, "issuer asks for "+role)
	}

	// The issued key is an ordinary user key.
	mustStatus(t, e.call("GET", "/v1/usage", userSecret, nil), 200, "issued key works")
	mustStatus(t, e.call("GET", "/v1/admin/keys", userSecret, nil), 403, "issued key is not admin")

	// SECURITY: every other route is refused for the issuer (least privilege, NIST AC-6).
	for _, c := range []struct{ m, p string }{
		{"GET", "/v1/admin/keys"}, {"PATCH", "/v1/admin/keys/" + userID}, {"GET", "/v1/admin/keys/" + userID + "/data"},
		{"DELETE", "/v1/admin/keys/" + userID + "/data"}, {"GET", "/v1/status"}, {"GET", "/v1/admin/usage"},
		{"GET", "/v1/admin/audit"}, {"POST", "/v1/admin/rebalance"}, {"GET", "/v1/models/m"}, {"GET", "/v1/usage"},
		{"POST", "/v1/chat/completions"}, {"POST", "/api/chat"}, {"GET", "/v1/admin/federation/hub"},
	} {
		mustStatus(t, e.call(c.m, c.p, iss, Map{"model": "m", "messages": []any{}}), 403, "issuer refused on "+c.m+" "+c.p)
	}

	// SECURITY: deletes only its own user keys; others look unknown (CWE-639, CWE-204).
	adminMade := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "alice"})
	adminUserID := adminMade.json["id"].(string)
	otherMade := e.call("POST", "/v1/admin/keys", other, Map{"name": "theirs"})
	otherUserID := otherMade.json["id"].(string)
	for name, id := range map[string]string{"admin's user key": adminUserID, "another issuer's key": otherUserID,
		"admin-root": "admin-root", "itself": issID, "unknown": "k0000000000"} {
		mustStatus(t, e.call("DELETE", "/v1/admin/keys/"+id, iss, nil), 404, "issuer delete "+name)
	}
	mustStatus(t, e.call("GET", "/v1/usage", adminMade.json["key"].(string), nil), 200, "admin's user key untouched")
	mustStatus(t, e.call("POST", "/v1/admin/keys", iss, Map{"name": "still-works"}), 201, "issuer itself not deleted")

	r := e.call("DELETE", "/v1/admin/keys/"+userID, iss, nil)
	mustStatus(t, r, 200, "issuer deletes its own key")
	mustStatus(t, e.call("GET", "/v1/usage", userSecret, nil), 401, "deleted key no longer works")
	mustStatus(t, e.call("DELETE", "/v1/admin/keys/"+userID, iss, nil), 404, "second delete")

	// The admin still manages everything, including issued keys and the issuer itself.
	mustStatus(t, e.call("DELETE", "/v1/admin/keys/"+otherUserID, adminKey, nil), 200, "admin deletes an issued key")
	mustStatus(t, e.call("DELETE", "/v1/admin/keys/"+issID, adminKey, nil), 200, "admin deletes the issuer")
	mustStatus(t, e.call("POST", "/v1/admin/keys", iss, Map{"name": "x"}), 401, "deleted issuer no longer works")

	// A user key cannot make an issuer.
	mustStatus(t, e.call("POST", "/v1/admin/keys", adminMade.json["key"].(string), Map{"name": "x", "role": "key_issuer"}), 403, "user key")
}

func TestKeyIssuerRateLimit(t *testing.T) {
	e := setup(t, nil)
	// Freeze the limiter clock so slow runners cannot refill the bucket between sequential calls.
	e.gw.keyLimit = NewRateLimiter(issuerRPS, issuerBurst, func() float64 { return 0 }, 1000)
	_, iss := issuerKey(t, e, "web-app")
	limited := 0
	for i := 0; i < int(issuerBurst)+10; i++ {
		if r := e.call("POST", "/v1/admin/keys", iss, Map{"name": "burst"}); r.status == 429 {
			limited++
		}
	}
	// SECURITY: a stolen issuer key cannot fill the key store at full speed (CWE-770).
	if limited == 0 {
		t.Fatalf("no request was rate limited after %d calls", int(issuerBurst)+10)
	}
}

func TestKeyIssuerFieldSurvivesRestartAndIsShared(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	e := setup(t, func(c *Config) { c.StateFile = state })
	issID, iss := issuerKey(t, e, "web-app")
	made := e.call("POST", "/v1/admin/keys", iss, Map{"name": "u"})
	id := made.json["id"].(string)
	e.gw.Keys.Save()
	ks := NewKeyStore(adminKey, 1000, state)
	if got := ks.lookup(id); got == nil || got.Issuer != issID || got.Role != "user" {
		t.Fatalf("issuer not kept across restart: %+v", got)
	}

	_, a, b := sharedPair(t, nil)
	_, issA := issuerKey(t, a, "web-app")
	madeA := a.call("POST", "/v1/admin/keys", issA, Map{"name": "u"})
	mustStatus(t, madeA, 201, "issue on replica A")
	// Replica B sees the issuer field from Redis, so the issuer may delete the key there.
	mustStatus(t, b.call("DELETE", "/v1/admin/keys/"+madeA.json["id"].(string), issA, nil), 200, "delete on replica B")
}

func TestDecodeKeyRejectsIssuerOnNonUserKey(t *testing.T) {
	// SECURITY: a stored record cannot pair an issuer with a non-user role (CWE-20, fail closed).
	for _, raw := range []string{
		`{"ID":"k1","Role":"admin","Hash":"` + sha256Hex([]byte("a")) + `","Issuer":"k2"}`,
		`{"ID":"k1","Role":"user","Hash":"` + sha256Hex([]byte("a")) + `","Issuer":"bad id!"}`,
		`{"ID":"k1","Role":"superuser","Hash":"` + sha256Hex([]byte("a")) + `"}`,
	} {
		if _, err := decodeKey([]byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	if _, err := decodeKey([]byte(`{"ID":"k1","Role":"key_issuer","Hash":"` + sha256Hex([]byte("a")) + `"}`)); err != nil {
		t.Fatalf("key_issuer record refused: %v", err)
	}
}
