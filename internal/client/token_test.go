package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
)

func TestSecretTokenRecoversAfterFailureAndRotation(t *testing.T) {
	cs := fake.NewSimpleClientset()
	ctx := context.Background()
	clock := time.Unix(1000, 0)
	cache := secretToken{now: func() time.Time { return clock }}
	if token := cache.get(ctx, cs, "agent", "auth"); token != "" {
		t.Fatal("absent Secret returned a token")
	}
	gets := func() int {
		n := 0
		for _, a := range cs.Actions() {
			if a.GetVerb() == "get" && a.GetResource().Resource == "secrets" {
				n++
			}
		}
		return n
	}
	for i := 0; i < 10; i++ {
		cache.get(ctx, cs, "agent", "auth")
	}
	if n := gets(); n != 1 {
		t.Fatalf("missing Secret looked up %d times instead of once", n)
	}
	secrets := cs.CoreV1().Secrets("agent")
	obj, err := secrets.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "auth"},
		Data: map[string][]byte{"token": []byte("initial")}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if token := cache.get(ctx, cs, "agent", "auth"); token != "" {
		t.Fatal("failed lookup retried before tokenRetry")
	}
	clock = clock.Add(tokenRetry)
	if token := cache.get(ctx, cs, "agent", "auth"); token != "initial" {
		t.Fatal("lookup did not recover after the Secret was created")
	}
	obj.Data["token"] = []byte("rotated")
	if _, err := secrets.Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	cache.invalidate("initial")
	if token := cache.get(ctx, cs, "agent", "auth"); token != "rotated" {
		t.Fatal("rejected token was not refreshed")
	}
	cache.invalidate("initial")
	if cache.value != "rotated" {
		t.Fatal("late rejection invalidated the refreshed token")
	}
}

// Who may not read the Secret gets a 401 from each agent: that is no reason
// to ask for the Secret again each time.
func TestRejectedWithoutToken(t *testing.T) {
	cs := fake.NewSimpleClientset()
	var cache secretToken
	for i := 0; i < 10; i++ {
		cache.invalidate(cache.get(context.Background(), cs, "agent", "auth"))
	}
	if n := len(cs.Actions()); n != 1 {
		t.Errorf("%d lookups", n)
	}
}

func TestDecodeErrorsAreReported(t *testing.T) {
	if v, err := decodeList[int]([]byte("[1,2]")); err != nil || len(v) != 2 {
		t.Errorf("%v, %v", v, err)
	}
	if v, err := decodeList[int]([]byte("<html>")); err == nil || v != nil {
		t.Errorf("%v, %v", v, err)
	}
}

// The agent says why it cannot answer: the status alone does not help.
func TestAgentErrorTextIsShown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no PMU on this node", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	k := NewKubeSource(cs, "capybara", "", 9876, "", "")
	if _, err := k.get(context.Background(), "agent", "/v1/counters", nil); err == nil || !strings.HasSuffix(err.Error(), ": no PMU on this node") {
		t.Errorf("%v", err)
	}
}
