package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galq5/kubecapybara/internal/cgroups"
)

const testPodUID = "11111111-2222-3333-4444-555555555555"

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The kernel enforces limits per container. With a sidecar that has none
// the pod's own cgroup is unlimited and never throttled.
func TestContainerLimitsAreSeenNextToAnUnlimitedSidecar(t *testing.T) {
	root := t.TempDir()
	pod := filepath.Join(root, "kubepods.slice", "kubepods-pod"+strings.ReplaceAll(testPodUID, "-", "_")+".slice")
	app := filepath.Join(pod, "cri-containerd-"+strings.Repeat("a", 64)+".scope")
	sidecar := filepath.Join(pod, "cri-containerd-"+strings.Repeat("b", 64)+".scope")
	writeFile(t, filepath.Join(pod, "cgroup.procs"), "")
	for dir, f := range map[string]map[string]string{
		pod:     {"memory.current": "560000000", "memory.max": "max", "cpu.max": "max 100000", "cpu.stat": "nr_periods 0\nnr_throttled 0"},
		app:     {"memory.current": "530000000", "memory.max": "536870912", "cpu.max": "10000 100000", "memory.stat": "inactive_file 0"},
		sidecar: {"memory.current": "30000000", "memory.max": "max", "cpu.max": "max 100000"},
	} {
		for name, content := range f {
			writeFile(t, filepath.Join(dir, name), content+"\n")
		}
	}
	stat := func(n int) {
		writeFile(t, filepath.Join(app, "cpu.stat"), fmt.Sprintf("nr_periods %d\nnr_throttled %d\nthrottled_usec %d\n", n, n-5, n*900))
	}
	a := &Agent{resolver: cgroups.NewResolver(root), rec: NewRecorder(), clock: newClock()}
	c := &cgroupfsCollector{}
	_ = c.Start(a)
	stat(1000) // before the agent: not ours
	c.Collect(NewWindow(time.Now(), time.Now()))
	stat(1100)
	w := NewWindow(time.Now(), time.Now())
	c.Collect(w)
	r := w.Entities["pod:"+testPodUID].Res
	if len(r.Containers) != 1 {
		t.Fatalf("want the limited container only: %+v", r.Containers)
	}
	if m := r.TightestMemory(); m.Container != strings.Repeat("a", 64) || m.Limit != 536870912 || m.Ratio() < 0.98 {
		t.Errorf("memory level %+v", m)
	}
	if th := r.WorstThrottling(); th.Container == "" || th.Periods != 100 || th.Throttled != 100 || th.QuotaMilli != 100 {
		t.Errorf("throttling %+v", th)
	}
	ser := a.rec.Series(time.Time{}, time.Now().Add(time.Hour))["pod:"+testPodUID]
	if last := ser[len(ser)-1]; last.ContainerMax != 536870912 || last.ThrottledPct != 100 {
		t.Errorf("sample %+v", last)
	}

	// a container that starts between two looks was throttled on our watch
	next := filepath.Join(pod, "cri-containerd-"+strings.Repeat("c", 64)+".scope")
	writeFile(t, filepath.Join(next, "cpu.max"), "10000 100000\n")
	writeFile(t, filepath.Join(next, "cpu.stat"), "nr_periods 30\nnr_throttled 30\nthrottled_usec 9\n")
	w = NewWindow(time.Now(), time.Now())
	c.Collect(w)
	if x := w.Entities["pod:"+testPodUID].Res.Containers[strings.Repeat("c", 64)]; x == nil || x.Throttled != 30 {
		t.Errorf("new container: %+v", x)
	}
}

func TestRedactArgsHidesSecrets(t *testing.T) {
	for _, in := range []string{
		`curl -H Authorization: Bearer S3CRET https://api`,
		`sh -c curl -H "Authorization: Basic S3CRET" https://api`,
		`curl -H authorization:S3CRET https://api`,
		`curl -u admin:S3CRET https://api`,
		`curl --user=admin:S3CRET https://api`,
		`curl -H Cookie: session=S3CRET; csrf=S3CRET`,
		`psql postgres://app:S3CRET@db:5432/shop`,
		`git clone https://S3CRETS3CRETS3CRETS3CRET@github.com/a/b`,
		`mysql -uroot -pS3CRET shop`,
		`/usr/bin/mysqldump --single-transaction -h db -pS3CRET shop`,
		`sshpass -p S3CRET ssh host`,
		`mongosh -u root -p S3CRET`,
		`redis-cli -h r -a S3CRET ping`,
		`openssl rsa -passin pass:S3CRET -in k`,
		`app --password=S3CRET --token S3CRET`,
		`env DB_PASSWORD=S3CRET app`,
		`echo eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJTM0NSRVQifQ.S3CRET`,
	} {
		if out := RedactArgs(in); strings.Contains(out, "S3CRET") || strings.Contains(out, "eyJ") {
			t.Errorf("%s\n  still shows %s", in, out)
		}
	}
	// nothing secret here: the command must stay readable
	for _, in := range []string{
		`curl -s http://payments:8080/health`,
		`docker run -u 1000:1000 -p 8080:80 nginx`,
		`npm install http://registry:4873/@scope/pkg`,
		`git clone ssh://git@github.com/a/b`,
		`mysql -h db -P 3306 --port 3306 shop`,
		`ssh -p 2222 host`,
		`nginx -g daemon off;`,
	} {
		if out := RedactArgs(in); out != in {
			t.Errorf("%s\n  became %s", in, out)
		}
	}
}

func TestNormalizeSQLDialects(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`SELECT * FROM users WHERE email = "bob@example.com" AND n = 'a\'b'`, `SELECT * FROM users WHERE email = ? AND n = ?`},
		{`SELECT 0xDEADBEEF, 1.5e-3`, `SELECT ?, ?`},
	} {
		if got := NormalizeMySQL(c.in); got != c.want {
			t.Errorf("mysql: %s", got)
		}
	}
	for _, c := range []struct{ in, want string }{
		{`SELECT "userId" FROM "Users" WHERE name = 'it''s'`, `SELECT "userId" FROM "Users" WHERE name = ?`}, // identifiers stay
		{`SELECT E'a\'secret' , 'b'`, `SELECT ? , ?`},
		{`DO $$ BEGIN PERFORM 'secret'; END $$`, `DO ?`},
	} {
		if got := NormalizeSQL(c.in); got != c.want {
			t.Errorf("postgres: %s", got)
		}
	}
	if got := ParseDBRequest(protoMySQL, append([]byte{22, 0, 0, 0, 3}, `SELECT "hunter2" AS x`...)); strings.Contains(got, "hunter2") {
		t.Errorf("mysql request keeps its data: %s", got)
	}
}
