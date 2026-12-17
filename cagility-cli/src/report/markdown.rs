use super::*;

fn escape_cell(s: &str) -> String {
    clean_single_line(s).replace('|', "\\|")
}

fn code_list(targets: &[String]) -> String {
    targets.iter().map(|t| format!("`{}`", t.replace('`', ""))).collect::<Vec<_>>().join(", ")
}

pub fn write(obs: &[Observation], findings: &[Finding]) -> String {
    let mut so = obs.to_vec();
    sort_observations(&mut so);
    let mut sf = findings.to_vec();
    sort_findings(&mut sf);
    let c = summary_counts(&so, &sf);
    let status = summarize_policy_status(&sf);
    let mut b = String::from("# cagility TLS Verification Summary\n\n## Overview\n\n| Metric | Count |\n| --- | ---: |\n");
    for (k, v) in [
        ("Endpoints", c.endpoints),
        ("Hybrid-selected", c.negotiated_hybrid),
        ("Classical", c.negotiated_classical),
        ("Handshake failed", c.handshake_failed),
        ("Unreachable", c.unreachable),
        ("Unknown", c.unknown),
        ("Policy pass", c.policy_pass),
        ("Policy fail", c.policy_fail),
        ("Policy waived", c.policy_waived),
        ("Policy unknown", c.policy_unknown),
    ] {
        b.push_str(&format!("| {k} | {v} |\n"));
    }
    let (mut ch, mut t13) = (Vec::<String>::new(), Vec::<String>::new());
    for o in &so {
        let name = o.target.display_name();
        for f in &o.flags {
            let list = match f.as_str() {
                FLAG_POSSIBLE_CLIENTHELLO_SIZE_ISSUE => &mut ch,
                FLAG_TLS13_NOT_SUPPORTED => &mut t13,
                _ => continue,
            };
            if !list.contains(&name) {
                list.push(name.clone());
            }
        }
    }
    ch.sort();
    t13.sort();
    if !ch.is_empty() || !t13.is_empty() {
        b.push_str("\n## Diagnostics\n\n");
        if !ch.is_empty() {
            b.push_str(&format!(
                "- **{FLAG_POSSIBLE_CLIENTHELLO_SIZE_ISSUE}**: {} — handshake failed in `pq-offered` mode while `classical-only` succeeded (inspect middleboxes or firewalls for ClientHello size limits).\n",
                code_list(&ch)
            ));
        }
        if !t13.is_empty() {
            b.push_str(&format!(
                "- **{FLAG_TLS13_NOT_SUPPORTED}**: {} — endpoint did not negotiate TLS 1.3.\n",
                code_list(&t13)
            ));
        }
    }
    b.push_str("\n## Observations\n\n| Target | Mode | Outcome | Group | Cert | Policy | Notes |\n| --- | --- | --- | --- | --- | --- | --- |\n");
    for o in &so {
        b.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            escape_cell(&o.target.display_name()),
            escape_cell(o.probe_mode.as_str()),
            escape_cell(o.outcome.as_str()),
            escape_cell(&format_group(&o.negotiated_group)),
            escape_cell(&dash(&o.cert_algorithm)),
            escape_cell(status.get(&o.id).map(|s| s.as_str()).unwrap_or("-")),
            escape_cell(&format_notes(o)),
        ));
    }
    b.push_str(&format!("\nNote: {FIXED_HYBRID_WORDING}.\n"));
    b
}
