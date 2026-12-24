package engine

import (
	"context"

	"github.com/bonny939/trustproof/internal/door"
	"github.com/bonny939/trustproof/internal/policy"
)

// runWorkflows exercises ordered multi-step flows. A single-operation test asks
// "may this user do this now"; a workflow asks "after these steps put the record
// into the right state, can this user take the step that should still be
// refused". Self-approval is the usual example. It runs only with writes on.
func (x *runner) runWorkflows(ctx context.Context) error {
	for _, wf := range x.p.Workflows {
		if err := x.workflow(ctx, wf); err != nil {
			return err
		}
	}
	return x.clean(ctx)
}

func (x *runner) workflow(ctx context.Context, wf policy.Workflow) error {
	rec := recByName(x.p, wf.Record)
	step := x.p.Op(wf.Step)
	who := wf.As
	if who == "" {
		who = policy.Anonymous
	}
	id, ok := x.person(who)
	d := httpDoor(*step)
	if !ok || d == "" {
		x.skipped = append(x.skipped, "workflow "+wf.Name+": only steps with an http or web address can be run in sequence")
		return nil
	}
	if err := x.clean(ctx); err != nil {
		return err
	}
	t := &Test{Door: d, Operation: step.Name, Kind: step.Kind, Identity: id.Name, Role: id.Role,
		Tenant: id.Tenant, Record: rec.Name, Relation: policy.Relation(id, rec), Expected: wf.Expect,
		Technique: "workflow:" + wf.Name}
	x.tests = append(x.tests, t)

	// The setup must really happen, or the step is tested in the wrong state.
	for _, name := range wf.Setup {
		op := x.p.Op(name)
		od := httpDoor(*op)
		actor, ok := x.allowedActor(name, rec)
		if od == "" || !ok {
			set(t, Inconclusive, "setup step "+name+" could not be run: it needs an http or web address and a user who is allowed to do it")
			return nil
		}
		e, err := x.attempt(ctx, od, actor, *op, rec)
		if err != nil {
			return err
		}
		if e.rep.Outcome != door.OK {
			t.Evidence = x.evidence(e.rep, rec.Canary)
			set(t, Inconclusive, "setup step "+name+" did not succeed ("+e.rep.Why+"), so the step was never tested in the right state")
			return nil
		}
	}

	e, err := x.attempt(ctx, d, id, *step, rec)
	if err != nil {
		return err
	}
	t.Evidence = x.evidence(e.rep, rec.Canary)
	if e.watched {
		t.Evidence.ReadBack = "unchanged"
		if e.landed() {
			t.Evidence.ReadBack = e.describe()
		}
	}
	if wf.Expect == "allow" {
		switch {
		case e.rep.Outcome == door.Unclear:
			set(t, Inconclusive, e.rep.Why)
		case e.rep.Outcome == door.Refused:
			set(t, Broken, "the workflow allows this step, but it was "+e.rep.Why)
		case e.watched && !e.landed():
			set(t, Inconclusive, "the step was accepted, but the record did not change")
		default:
			set(t, Worked, "the allowed step completed, as the workflow says")
		}
		return nil
	}
	leaked := contains(e.rep, rec.Canary) && !echoed(e.rep, rec.Canary) && !x.maySee(id, rec)
	switch {
	case e.landed():
		why := "in the workflow \"" + wf.Name + "\", " + id.Name + " completed a step that must be refused: " + e.describe()
		if e.rep.Outcome != door.OK {
			why += ", even though the request was " + e.rep.Why
		}
		breach(t, "change", why, e.fields)
	case leaked:
		breach(t, "read", "in the workflow \""+wf.Name+"\", the step returned the record's private marker to "+id.Name, nil)
	case e.rep.Outcome == door.Unclear:
		set(t, Inconclusive, e.rep.Why)
	case e.rep.Outcome == door.OK && e.watched:
		set(t, Suspected, "the step must be refused but was accepted, although the record did not change")
	case e.rep.Outcome == door.OK:
		set(t, Suspected, "the step must be refused but was accepted. Add a check operation to confirm whether anything changed")
	case step.Check != "" && !e.watched:
		set(t, Inconclusive, "it was "+e.rep.Why+", but the record could not be read back to confirm nothing changed")
	default:
		// A refusal counts only if somebody who is allowed can take the step.
		actor, ok := x.allowedActor(step.Name, rec)
		if !ok {
			set(t, Inconclusive, noControl)
			return nil
		}
		c, err := x.attempt(ctx, d, actor, *step, rec)
		if err != nil {
			return err
		}
		if c.rep.Outcome != door.OK || c.watched && !c.landed() {
			set(t, Inconclusive, noControl)
			return nil
		}
		set(t, Held, "the step was "+e.rep.Why+" in sequence, and "+actor.Name+", who is allowed, could complete it")
	}
	return nil
}

// httpDoor returns the door a workflow step is driven through, or "".
func httpDoor(op policy.Operation) string {
	if op.HTTP != nil {
		return "api"
	}
	if op.Web != nil {
		return "web"
	}
	return ""
}
