package k8smeta

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// scaledRS is the message of a ScalingReplicaSet event. Kubernetes merges the
// events of a Deployment when there are many, and keeps the newest message.
var scaledRS = regexp.MustCompile(`^(?:\(combined from similar events\): )?Scaled (up|down) replica set (\S+) (?:from (\d+) to \d+|to \d+ from (\d+))`)

// scaling is the last time a Deployment changed the size of a ReplicaSet in
// the same way.
type scaling struct {
	rs       *ReplicaSet
	up       bool
	fromZero bool
	at       time.Time
}

// reusedRollouts finds the rollouts that made no new ReplicaSet: a Deployment
// that goes back to an earlier version scales up the one it still has. Events
// do not tell them from scaling, but then no other version had pods.
func reusedRollouts(events []corev1.Event, m *Meta, since time.Time) []Change {
	byDeploy := map[string][]scaling{}
	for i := range events {
		e := &events[i]
		if e.Reason != "ScalingReplicaSet" {
			continue
		}
		x := scaledRS.FindStringSubmatch(e.Message)
		if x == nil {
			continue
		}
		rs := m.ReplicaSets[e.InvolvedObject.Namespace+"/"+x[2]]
		if rs == nil || rs.Deployment == "" {
			continue
		}
		_, at := eventTimes(e)
		k := rs.Namespace + "/" + rs.Deployment
		byDeploy[k] = append(byDeploy[k], scaling{rs, x[1] == "up", x[3]+x[4] == "0", at})
	}
	var out []Change
	for k, all := range byDeploy {
		for _, s := range all {
			// the first event of a new ReplicaSet follows its creation
			if !s.up || !s.fromZero || s.at.Before(since) || s.at.Sub(s.rs.Created) < 30*time.Second || !m.replacedOther(k, s, all) {
				continue
			}
			text := fmt.Sprintf("rollback of deployment %s to an earlier version (revision %s", k, s.rs.Revision)
			if h := s.rs.earlier(); len(h) > 0 {
				text += ", before that " + h[len(h)-1]
			}
			out = append(out, Change{Time: s.at, Kind: "rollout", Namespace: s.rs.Namespace, Name: "Deployment/" + s.rs.Deployment, Text: text + ")"})
		}
	}
	return out
}

// replacedOther reports whether another version of the Deployment had pods
// when s happened: they were stopped for it, or still run because the new
// ones do not become ready.
func (m *Meta) replacedOther(deployment string, s scaling, all []scaling) bool {
	for _, o := range all {
		if d := o.at.Sub(s.at); o.rs != s.rs && !o.up && d > -2*time.Minute && d < 15*time.Minute {
			return true
		}
	}
	other := func(p *Pod) bool {
		return p.OwnerKind == "ReplicaSet" && p.Namespace+"/"+strings.TrimPrefix(p.Workload, "Deployment/") == deployment &&
			p.OwnerName != s.rs.Name && p.Created.Before(s.at)
	}
	for _, p := range m.Pods {
		if other(p) {
			return true
		}
	}
	for _, g := range m.Gone {
		if other(g.Pod) && g.At.After(s.at) {
			return true
		}
	}
	return false
}

// earlier returns the revisions a ReplicaSet had before, oldest first.
func (rs *ReplicaSet) earlier() []string {
	if rs.History == "" {
		return nil
	}
	return strings.Split(rs.History, ",")
}

// firstRevision is the revision a ReplicaSet was created as.
func (rs *ReplicaSet) firstRevision() string {
	if h := rs.earlier(); len(h) > 0 {
		return h[0]
	}
	return rs.Revision
}
