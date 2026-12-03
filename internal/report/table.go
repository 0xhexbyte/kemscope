// Package report renders results for the terminal.
package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/0xhexbyte/kemscope/internal/result"
)

func s(p *string) string {
	if p == nil {
		return "-"
	}
	return *p
}

// verdictColor maps verdicts to ANSI colours. Every code has the same byte
// length so tabwriter alignment survives.
var verdictColor = map[string]string{
	result.PQReady:                "\x1b[32m",
	result.PQAcceptedNotPreferred: "\x1b[33m",
	result.ClassicOnly:            "\x1b[31m",
	result.PQIntolerant:           "\x1b[35m",
	result.Unreachable:            "\x1b[90m",
}

// Table writes a per-endpoint table and the summary. Closed SSH ports are
// hidden unless verbose; color wraps the verdict column in ANSI colours.
func Table(w io.Writer, r *result.Result, verbose, color bool) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	verdictHdr := "VERDICT"
	if color {
		// same invisible byte count as a painted verdict, keeps columns aligned
		verdictHdr = "\x1b[39m" + verdictHdr + "\x1b[0m"
	}
	fmt.Fprintf(tw, "HOST\tPORT\tIP\t%s\tPQ GROUP\tPREFERRED\tVERSION\tNOTES\n", verdictHdr)
	for _, h := range r.Hosts {
		for _, e := range h.Endpoints {
			if e.Proto == "ssh" && e.Verdict == result.Unreachable && !verbose {
				continue
			}
			var notes []string
			if e.Reason != "" {
				notes = append(notes, e.Reason)
			}
			if h.Provider != "generic" {
				n := h.Provider
				if h.EdgeOnly {
					n += " edge"
				}
				notes = append(notes, n)
			}
			if hy := e.Hygiene; hy != nil {
				for _, f := range []struct {
					v *bool
					n string
				}{{hy.TLS10, "TLS1.0"}, {hy.TLS11, "TLS1.1"}, {hy.RSAKex, "RSA-kex"}} {
					if f.v != nil && *f.v {
						notes = append(notes, f.n)
					}
				}
			}
			if c := e.Cert; c != nil && (c.Expired || c.ExpiresSoon) {
				notes = append(notes, "cert-expiry")
			}
			pq, pref, ver := s(e.PQGroup), s(e.PreferredGroup), s(e.Version)
			if e.Proto == "ssh" {
				pq, pref, ver = "-", "-", e.Banner
				if len(e.PQKex) > 0 {
					pq = e.PQKex[0]
					if len(e.PQKex) > 1 {
						pq += fmt.Sprintf(" (+%d)", len(e.PQKex)-1)
					}
				}
			}
			fmt.Fprintf(tw, "%s\t%d/%s\t%s\t%s\t%s\t%s\t%s\t%s\n", h.Name, e.Port, e.Proto, e.IP, paint(e.Verdict, color), pq, pref, ver, strings.Join(notes, " "))
		}
	}
	tw.Flush()
	sm := r.Summary
	fmt.Fprintf(w, "\n%d of %d answering endpoints PQ-ready (%d%%)", sm.PQReady, sm.Endpoints, sm.Score)
	fmt.Fprintf(w, " | not preferred %d, classic-only %d, pq-intolerant %d, unreachable TLS %d, skipped %d, ssh-only hosts %d\n",
		sm.PQAcceptedNotPreferred, sm.ClassicOnly, sm.PQIntolerant, sm.Unreachable, sm.Skipped, sm.SSHOnlyHosts)
	if d := r.Discovery; d != nil {
		fmt.Fprintf(w, "Discovery: %s, %d names, %d resolved, %d unresolved", d.Source, d.Names, d.Resolved, d.Unresolved)
		if d.Capped {
			fmt.Fprint(w, ", capped")
		}
		if d.WildcardCert || d.WildcardDNS {
			fmt.Fprint(w, " (wildcard cert/DNS: some hosts may be hidden)")
		}
		fmt.Fprintln(w)
	}
	if r.Partial {
		fmt.Fprintln(w, "PARTIAL: the scan hit its deadline; some endpoints were not probed.")
	}
	fmt.Fprintln(w, "Key exchange only, point in time. CDN-fronted hosts: only the edge hop was tested.")
}

func paint(verdict string, color bool) string {
	c, ok := verdictColor[verdict]
	if !color || !ok {
		return verdict
	}
	return c + verdict + "\x1b[0m"
}
