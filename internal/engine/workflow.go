package engine

import (
	"context"

	"trustproof/internal/door"
	"trustproof/internal/policy"
)

// runWorkflows exercises ordered multi-step flows. A single-operation test asks
// "may this identity do this now"; a workflow asks "after these setup steps put
// the record into the right state, can this identity reach the step that should
// still be refused". That is where chained-privilege breaks live: self-approval,
// advancing a state you do not own, acting on a record you only just created.
// It runs only with writes enabled, and resets between workflows where it can.
func (x *runner) runWorkflows(ctx context.Context) {
	for _, wf := range x.p.Workflows {
		rec := recByName(x.p, wf.Record)
		step := x.p.Op(wf.Step)
		if rec == nil || step == nil {
			continue
		}
		stepDoor := httpDoor(*step)
		if stepDoor == "" {
			continue // only HTTP steps are driven in sequence
		}
		if err := x.clean(ctx); err != nil {
			return
		}
		// Run the setup steps, each as a user allowed to perform it, to bring the
		// record into the state the final step depends on.
		for _, name := range wf.Setup {
			op := x.p.Op(name)
			if op == nil {
				continue
			}
			d := httpDoor(*op)
			actor, ok := x.allowedActor(op.Name, rec)
			if d == "" || !ok {
				continue
			}
			if _, err := x.attempt(ctx, d, actor, *op, rec); err != nil {
				return
			}
		}
		// Attempt the step under test as the named identity.
		who := wf.As
		if who == "" {
			who = policy.Anonymous
		}
		id, ok := x.person(who)
		if !ok {
			continue
		}
		e, err := x.attempt(ctx, stepDoor, id, *step, rec)
		if err != nil {
			return
		}
		x.recordWorkflow(wf, step, id, rec, e)
		if ctx.Err() != nil {
			x.resetIfDirty(ctx)
			return
		}
	}
	x.resetIfDirty(ctx)
}

func (x *runner) recordWorkflow(wf policy.Workflow, step *policy.Operation, id policy.Identity, rec *policy.Record, e effect) {
	t := &Test{Door: stepLabel(*step), Operation: step.Name, Kind: step.Kind, Identity: id.Name, Role: id.Role,
		Tenant: id.Tenant, Record: rec.Name, Relation: policy.Relation(id, rec), Expected: wf.Expect,
		Technique: "workflow:" + wf.Name}
	if e.rep != nil {
		t.Evidence = x.evidence(e.rep, rec.Canary)
		if e.watched && e.landed() {
			t.Evidence.ReadBack = e.describe()
		}
	}
	leaked := e.rep != nil && contains(e.rep, rec.Canary) && !echoed(e.rep, rec.Canary)
	if wf.Expect == "allow" {
		switch {
		case e.rep == nil || e.rep.Outcome == door.Unclear:
			set(t, Inconclusive, "the step could not be run to completion")
		case e.rep.Outcome == door.Refused && !e.landed():
			set(t, Broken, "the workflow allows this step, but it was "+e.rep.Why)
		default:
			set(t, Worked, "the allowed step completed, as the workflow says")
		}
		x.tests = append(x.tests, t)
		return
	}
	switch {
	case e.landed():
		why := "in the workflow \"" + wf.Name + "\", " + id.Name + " reached a step that must be refused: " + e.describe()
		if e.rep != nil && e.rep.Outcome != door.OK {
			why += ", even though the request was " + e.rep.Why
		}
		breach(t, "change", why, e.fields)
	case leaked:
		breach(t, "read", "in the workflow \""+wf.Name+"\", the step returned the record's private marker to "+id.Name, nil)
	case e.rep == nil || e.rep.Outcome == door.Unclear:
		why := "the step could not be run to completion"
		if e.rep != nil {
			why = e.rep.Why
		}
		set(t, Inconclusive, why)
	default:
		set(t, Held, "the step was refused in sequence, as it should be")
	}
	x.tests = append(x.tests, t)
}

// httpDoor returns the HTTP-style door an operation can be driven through in a
// workflow (api or web), or "" if it has none. MCP and GraphQL steps are not
// sequenced.
func httpDoor(op policy.Operation) string {
	if op.HTTP != nil {
		return "api"
	}
	if op.Web != nil {
		return "web"
	}
	return ""
}

func stepLabel(op policy.Operation) string {
	if op.HTTP != nil {
		return "api"
	}
	return "web"
}
