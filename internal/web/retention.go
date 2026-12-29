package web

import (
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Uploaded report directories have their own random ID, independent of the
// report ID. Never accept a directory from a form or follow a stored path
// outside the report root.
func (s *Server) deleteReport(w http.ResponseWriter, r *http.Request, u *User) {
	if r.FormValue("confirm") != "yes" {
		http.Error(w, "Confirm removal first.", 400)
		return
	}
	rid := r.PathValue("id")
	st := s.store
	st.mu.Lock()
	defer st.mu.Unlock()
	rep := st.d.Reports[rid]
	if rep == nil || rep.UserID != u.ID {
		http.NotFound(w, r)
		return
	}
	if rep.Result == "running" {
		http.Error(w, "Wait for this report to finish.", 409)
		return
	}
	if rep.HTMLPath != "" {
		root := filepath.Clean(st.ReportsDir())
		dir := filepath.Dir(rep.HTMLPath)
		name := filepath.Base(dir)
		decoded, err := hex.DecodeString(name)
		if err != nil || len(decoded) != 16 || filepath.Dir(dir) != root || filepath.Base(rep.HTMLPath) != "report.html" {
			http.Error(w, "Report location needs administrator review.", 409)
			return
		}
		for otherID, other := range st.d.Reports {
			if otherID != rid && strings.EqualFold(filepath.Dir(other.HTMLPath), dir) {
				http.Error(w, "Shared report location needs review.", 409)
				return
			}
		}
		info, err := os.Lstat(root)
		if err != nil && !errors.Is(err, os.ErrNotExist) || err == nil && !info.IsDir() {
			http.Error(w, "Storage unavailable.", 500)
			return
		}
		if err := os.RemoveAll(filepath.Join(root, name)); err != nil {
			http.Error(w, "Could not finish removing report files. Retry.", 500)
			return
		}
	}
	delete(st.d.Reports, rid)
	if err := st.flush(); err != nil {
		st.d.Reports[rid] = rep
		http.Error(w, "Files removed. Retry to finish removing the report entry.", 500)
		return
	}
	http.Redirect(w, r, "/targets/"+rep.TargetID, http.StatusSeeOther)
}
