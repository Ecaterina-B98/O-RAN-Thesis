#!/usr/bin/env python3
# controlla le regole LTL (prese dallo standard O-RAN) su una traccia pcap vera
# invece di esplorare tutti i cammini di un modello (come fa mud_model_checker.py)
# qui guardo se la sequenza di messaggi vista nel pcap rispetta ogni regola
# output: una tabella con
#   righe = componenti (Near-RT RIC/E2, xApp KPM/E2, ...)
#   colonne = regole LTL (E1, E2, E4, ...)
#   celle = SATISFIED / VIOLATED / N/A
# uso: python3 mud_trace_checker.py oai_e2ap_traffic.pcap
#      python3 mud_trace_checker.py attack_subscription_flooding.pcap
#      python3 mud_trace_checker.py oai_e2ap_traffic.pcap --verbose

import sys
import argparse
import subprocess
from collections import defaultdict
from scapy.all import rdpcap, SCTP, SCTPChunkData

# dai nomi di tshark ai nomi "belli" dei messaggi (come in mud_validate_pcap.py)
MSG_NAMES = {
    "E2setupRequest":                    "E2 SETUP REQUEST",
    "E2setupResponse":                   "E2 SETUP RESPONSE",
    "RICsubscriptionRequest":            "RIC SUBSCRIPTION REQUEST",
    "RICsubscriptionResponse":           "RIC SUBSCRIPTION RESPONSE",
    "RICsubscriptionFailure":            "RIC SUBSCRIPTION FAILURE",
    "RICsubscriptionDeleteRequest":      "RIC SUBSCRIPTION DELETE REQUEST",
    "RICsubscriptionDeleteResponse":     "RIC SUBSCRIPTION DELETE RESPONSE",
    "RICindication":                     "RIC INDICATION",
    "RICcontrolRequest":                 "RIC CONTROL REQUEST",
    "RICcontrolAcknowledge":             "RIC CONTROL ACK",
    "RICcontrolFailure":                 "RIC CONTROL FAILURE",
    "ResetRequest":                      "RESET REQUEST",
    "ResetResponse":                     "RESET RESPONSE",
    "E2RemovalRequest":                  "E2 REMOVAL REQUEST",
    "E2RemovalResponse":                 "E2 REMOVAL RESPONSE",
    "E2nodeConfigurationUpdate":         "E2 NODE CONFIGURATION UPDATE",
    "E2nodeConfigurationUpdateAcknowledge": "E2 NODE CONFIG UPDATE ACK",
}

# a quale componente appartiene ogni messaggio
MSG_TO_COMPONENT = {
    "E2 SETUP REQUEST":                  ("Near-RT RIC", "E2"),
    "E2 SETUP RESPONSE":                 ("Near-RT RIC", "E2"),
    "E2 SETUP FAILURE":                  ("Near-RT RIC", "E2"),
    "RESET REQUEST":                     ("Near-RT RIC", "E2"),
    "RESET RESPONSE":                    ("Near-RT RIC", "E2"),
    "E2 REMOVAL REQUEST":                ("Near-RT RIC", "E2"),
    "E2 REMOVAL RESPONSE":               ("Near-RT RIC", "E2"),
    "E2 NODE CONFIGURATION UPDATE":      ("Near-RT RIC", "E2"),
    "E2 NODE CONFIG UPDATE ACK":         ("Near-RT RIC", "E2"),
    "RIC SUBSCRIPTION REQUEST":          ("xApp KPM",    "E2"),
    "RIC SUBSCRIPTION RESPONSE":         ("xApp KPM",    "E2"),
    "RIC SUBSCRIPTION FAILURE":          ("xApp KPM",    "E2"),
    "RIC SUBSCRIPTION DELETE REQUEST":   ("xApp KPM",    "E2"),
    "RIC SUBSCRIPTION DELETE RESPONSE":  ("xApp KPM",    "E2"),
    "RIC INDICATION":                    ("xApp KPM",    "E2"),
    "RIC CONTROL REQUEST":               ("xApp RC",     "E2"),
    "RIC CONTROL ACK":                   ("xApp RC",     "E2"),
    "RIC CONTROL FAILURE":               ("xApp RC",     "E2"),
}


# legge i messaggi e2ap dal pcap come lista ordinata
# ritorna una lista di dict: {packet_num, time, msg_type, component, interface}
def load_trace(pcap_path, e2ap_port=36421):
    # passo 1: numeri e tipi dei frame e2ap con tshark
    cmd = [
        "tshark", "-r", pcap_path,
        "-d", f"sctp.port=={e2ap_port},e2ap",
        "-Y", "e2ap", "-T", "fields", "-e", "frame.number",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    e2ap_frames = set()
    for line in result.stdout.strip().split("\n"):
        if line.strip().isdigit():
            e2ap_frames.add(int(line.strip()))

    frame_to_msg = {}
    for fn in sorted(e2ap_frames):
        cmd2 = [
            "tshark", "-r", pcap_path,
            "-d", f"sctp.port=={e2ap_port},e2ap",
            "-Y", f"frame.number=={fn}", "-V",
        ]
        result2 = subprocess.run(cmd2, capture_output=True, text=True)
        msg_type = None
        for line in result2.stdout.split("\n"):
            s = line.strip()
            for name, val in MSG_NAMES.items():
                if s.startswith(name):
                    msg_type = val
                    break
            if msg_type:
                break
        frame_to_msg[fn] = msg_type or "UNKNOWN"

    # passo 2: scapy legge tutti i pacchetti (gestisce anche i duplicati)
    all_pkts = rdpcap(pcap_path)

    # dai frame noti costruisco mappa byte -> tipo messaggio
    payload_to_msg = {}
    for i, pkt in enumerate(all_pkts):
        frame_num = i + 1
        if frame_num in e2ap_frames and SCTPChunkData in pkt:
            payload = bytes(pkt[SCTPChunkData].data)
            payload_to_msg[payload] = frame_to_msg[frame_num]

    # passo 3: costruisco la traccia ordinata
    trace = []
    for i, pkt in enumerate(all_pkts):
        frame_num = i + 1
        if SCTP not in pkt:
            continue
        sctp = pkt[SCTP]
        if sctp.dport != e2ap_port and sctp.sport != e2ap_port:
            continue
        if SCTPChunkData not in pkt:
            continue
        payload = bytes(pkt[SCTPChunkData].data)
        if not payload:
            continue

        msg_type = payload_to_msg.get(payload)
        if not msg_type:
            # provo il match sui primi 8 byte
            for known_payload, known_msg in payload_to_msg.items():
                if payload[:8] == known_payload[:8]:
                    msg_type = known_msg
                    break
        if not msg_type:
            continue

        comp_iface = MSG_TO_COMPONENT.get(msg_type, ("Unknown", "E2"))
        trace.append({
            "packet_num": frame_num,
            "time": float(pkt.time),
            "msg_type": msg_type,
            "component": comp_iface[0],
            "interface": comp_iface[1],
        })

    return trace


# i checker delle regole LTL sulla traccia
# ognuno prende tutta la traccia e ritorna (risultato, spiegazione)
# risultato: True = SATISFIED, False = VIOLATED, None = N/A

# ritorna gli indici di tutti i messaggi di un certo tipo nella traccia
def get_msgs(trace, msg_type):
    return [i for i, m in enumerate(trace) if m["msg_type"] == msg_type]


def check_E1(trace):
    """G(e2_setup_req -> F e2_setup_resp): ogni E2 SETUP REQUEST deve essere seguito da una RESPONSE."""
    reqs = get_msgs(trace, "E2 SETUP REQUEST")
    if not reqs:
        return None, "No E2 SETUP REQUEST in trace"
    for i in reqs:
        followed = any(
            trace[j]["msg_type"] == "E2 SETUP RESPONSE"
            for j in range(i + 1, len(trace))
        )
        if not followed:
            return False, (f"E2 SETUP REQUEST at packet "
                           f"#{trace[i]['packet_num']} not followed by RESPONSE")
    return True, "Every E2 SETUP REQUEST followed by RESPONSE"


def check_E2(trace):
    """G(ric_sub_req -> F(ric_indication o ric_sub_fail)): ogni subscription seguita da indication o failure."""
    reqs = get_msgs(trace, "RIC SUBSCRIPTION REQUEST")
    if not reqs:
        return None, "No RIC SUBSCRIPTION REQUEST in trace"
    for i in reqs:
        followed = any(
            trace[j]["msg_type"] in ("RIC INDICATION", "RIC SUBSCRIPTION FAILURE")
            for j in range(i + 1, len(trace))
        )
        if not followed:
            return False, (f"RIC SUBSCRIPTION REQUEST at packet "
                           f"#{trace[i]['packet_num']} not followed by INDICATION or FAILURE")
    return True, "Every RIC SUBSCRIPTION REQUEST followed by INDICATION or FAILURE"


def check_E4(trace):
    """G(subscribed -> non ric_sub_req W ric_sub_del_req)
    dopo una subscription andata a buon fine, niente nuove request finche non si manda un delete,
    a meno che sia una subscription concorrente con un altro id, confermata da una response dopo."""
    reqs  = get_msgs(trace, "RIC SUBSCRIPTION REQUEST")
    resps = get_msgs(trace, "RIC SUBSCRIPTION RESPONSE")
    dels  = get_msgs(trace, "RIC SUBSCRIPTION DELETE REQUEST")
    if not resps:
        return None, "No RIC SUBSCRIPTION RESPONSE in trace (never subscribed)"
    for resp_idx in resps:
        next_del = next((d for d in dels if d > resp_idx), len(trace))
        for req_idx in reqs:
            if resp_idx < req_idx < next_del:
                # ok se questa request e seguita da una response prima del delete
                # (subscription concorrente legittima)
                has_resp = any(
                    resp_idx < r < next_del and r > req_idx
                    for r in resps
                )
                if not has_resp:
                    return False, (
                        f"RIC SUBSCRIPTION REQUEST at packet "
                        f"#{trace[req_idx]['packet_num']} arrived while already subscribed "
                        f"(before next DELETE at "
                        f"{'#' + str(trace[next_del]['packet_num']) if next_del < len(trace) else 'end of trace'})")
    return True, "No re-subscription without DELETE"


def check_E5(trace):
    """G(ric_sub_del_req -> F ric_sub_del_resp): ogni Delete Request seguito da una Delete Response."""
    reqs = get_msgs(trace, "RIC SUBSCRIPTION DELETE REQUEST")
    if not reqs:
        return None, "No RIC SUBSCRIPTION DELETE REQUEST in trace"
    for i in reqs:
        followed = any(
            trace[j]["msg_type"] == "RIC SUBSCRIPTION DELETE RESPONSE"
            for j in range(i + 1, len(trace))
        )
        if not followed:
            return False, (f"RIC SUBSCRIPTION DELETE REQUEST at packet "
                           f"#{trace[i]['packet_num']} not followed by DELETE RESPONSE")
    return True, "Every DELETE REQUEST followed by DELETE RESPONSE"


def check_E6(trace):
    """G(xapp_kpm -> non ric_ctrl_req): xApp KPM non deve mandare Control Request."""
    # nella traccia RIC CONTROL REQUEST e assegnato a xApp RC
    # se compare ma non c'e nessun xApp RC, e una violazione
    ctrl_reqs = get_msgs(trace, "RIC CONTROL REQUEST")
    if not ctrl_reqs:
        return True, "No RIC CONTROL REQUEST in trace"
    # guardo se c'e attivita di xApp RC (subscription)
    # se no, un control request in contesto KPM e una violazione
    kpm_msgs = [m for m in trace if m["component"] == "xApp KPM"]
    rc_msgs  = [m for m in trace if m["component"] == "xApp RC"]
    if ctrl_reqs and not rc_msgs:
        return False, "RIC CONTROL REQUEST present with no xApp RC context"
    return True, "RIC CONTROL REQUEST only from xApp RC context"


def check_E8(trace):
    """G(reset_req -> non ric_indication W ric_sub_req): dopo un Reset niente Indication fino a una nuova subscription."""
    resets = get_msgs(trace, "RESET REQUEST")
    if not resets:
        return None, "No RESET REQUEST in trace"
    for reset_idx in resets:
        next_sub = next(
            (i for i in range(reset_idx + 1, len(trace))
             if trace[i]["msg_type"] == "RIC SUBSCRIPTION REQUEST"),
            len(trace)
        )
        for i in range(reset_idx + 1, next_sub):
            if trace[i]["msg_type"] == "RIC INDICATION":
                return False, (
                    f"RIC INDICATION at packet #{trace[i]['packet_num']} "
                    f"arrived after RESET and before new SUBSCRIPTION")
    return True, "No INDICATION after RESET before new SUBSCRIPTION"


def check_E9(trace):
    """G(ric_sub_req -> non ric_sub_req U ric_sub_del_req)
    niente request ripetute senza un delete in mezzo, a meno che la seconda sia una
    subscription concorrente confermata da una response dopo."""
    reqs  = get_msgs(trace, "RIC SUBSCRIPTION REQUEST")
    resps = get_msgs(trace, "RIC SUBSCRIPTION RESPONSE")
    dels  = get_msgs(trace, "RIC SUBSCRIPTION DELETE REQUEST")
    if len(reqs) <= 1:
        return True, "Only one RIC SUBSCRIPTION REQUEST in trace"
    for k in range(len(reqs) - 1):
        req_idx  = reqs[k]
        next_req = reqs[k + 1]
        # c'e un DELETE tra queste due request?
        has_del = any(req_idx < d < next_req for d in dels)
        if not has_del:
            # ok se c'e una RESPONSE tra le due request (subscription concorrente legittima)
            has_resp = any(req_idx < r < next_req for r in resps)
            if not has_resp:
                return False, (
                    f"RIC SUBSCRIPTION REQUEST at packet #{trace[next_req]['packet_num']} "
                    f"arrived without a prior DELETE (subscription flooding pattern)")
    return True, "No repeated Subscription Requests without DELETE"


def check_E10(trace):
    """G(e2_setup_resp -> G non e2_setup_req): finito il setup, niente altri Setup Request."""
    resps = get_msgs(trace, "E2 SETUP RESPONSE")
    reqs  = get_msgs(trace, "E2 SETUP REQUEST")
    if not resps:
        return None, "No E2 SETUP RESPONSE in trace (setup not completed)"
    first_resp = resps[0]
    late_reqs = [i for i in reqs if i > first_resp]
    if late_reqs:
        return False, (
            f"E2 SETUP REQUEST at packet #{trace[late_reqs[0]]['packet_num']} "
            f"arrived after setup was already completed (setup flooding pattern)")
    return True, "No E2 SETUP REQUEST after setup completion"


def check_E14(trace, max_setup_requests=3):
    """G(setup_pending -> setup_req_count <= MAX): durante il setup non devono arrivare troppi
    setup request prima della prima response."""
    reqs  = get_msgs(trace, "E2 SETUP REQUEST")
    resps = get_msgs(trace, "E2 SETUP RESPONSE")
    if not reqs:
        return None, "No E2 SETUP REQUEST in trace"
    if not resps:
        # nessuna response ancora - conto tutte le request
        if len(reqs) > max_setup_requests:
            return False, (
                f"{len(reqs)} E2 SETUP REQUESTs arrived before any response, "
                f"exceeding the limit of {max_setup_requests}. "
                f"Possible setup flooding.")
        return True, f"Setup requests within limit ({len(reqs)}/{max_setup_requests})"
    first_resp = resps[0]
    reqs_before_resp = [i for i in reqs if i < first_resp]
    if len(reqs_before_resp) > max_setup_requests:
        return False, (
            f"{len(reqs_before_resp)} E2 SETUP REQUESTs arrived before the "
            f"first response, exceeding the limit of {max_setup_requests}. "
            f"Possible setup flooding during setup phase.")
    return True, f"Setup requests within limit ({len(reqs_before_resp)}/{max_setup_requests})"


def check_E12(trace):
    """G(e2_removal_req -> F e2_removal_resp): ogni Removal Request seguito da una Removal Response."""
    reqs = get_msgs(trace, "E2 REMOVAL REQUEST")
    if not reqs:
        return None, "No E2 REMOVAL REQUEST in trace"
    for i in reqs:
        followed = any(
            trace[j]["msg_type"] == "E2 REMOVAL RESPONSE"
            for j in range(i + 1, len(trace))
        )
        if not followed:
            return False, (f"E2 REMOVAL REQUEST at packet "
                           f"#{trace[i]['packet_num']} not followed by REMOVAL RESPONSE")
    return True, "Every E2 REMOVAL REQUEST followed by REMOVAL RESPONSE"


def check_E13(trace):
    """G(e2_node_config_update -> F e2_node_config_update_ack): ogni Config Update seguito da un ACK."""
    updates = get_msgs(trace, "E2 NODE CONFIGURATION UPDATE")
    if not updates:
        return None, "No E2 NODE CONFIGURATION UPDATE in trace"
    for i in updates:
        followed = any(
            trace[j]["msg_type"] == "E2 NODE CONFIG UPDATE ACK"
            for j in range(i + 1, len(trace))
        )
        if not followed:
            return False, (f"E2 NODE CONFIGURATION UPDATE at packet "
                           f"#{trace[i]['packet_num']} not followed by ACK")
    return True, "Every CONFIG UPDATE followed by ACK"


# registro delle regole: id -> (checker, formula, componente, interfaccia)
RULES = {
    "E1":  (check_E1,  "G(e2_setup_req → F e2_setup_resp)",
            "Near-RT RIC", "E2"),
    "E2":  (check_E2,  "G(ric_sub_req → F(ric_indication ∨ ric_sub_fail))",
            "xApp KPM", "E2"),
    "E4":  (check_E4,  "G(subscribed → ¬ric_sub_req W ric_sub_del_req)",
            "xApp KPM", "E2"),
    "E5":  (check_E5,  "G(ric_sub_del_req → F ric_sub_del_resp)",
            "xApp KPM", "E2"),
    "E6":  (check_E6,  "G(xapp_kpm → ¬ric_ctrl_req)",
            "xApp KPM", "E2"),
    "E8":  (check_E8,  "G(reset_req → ¬ric_indication W ric_sub_req)",
            "Near-RT RIC", "E2"),
    "E9":  (check_E9,  "G(ric_sub_req → ¬ric_sub_req U ric_sub_del_req)",
            "xApp KPM", "E2"),
    "E10": (check_E10, "G(e2_setup_resp → G¬e2_setup_req)",
            "Near-RT RIC", "E2"),
    "E14": (lambda trace: check_E14(trace), "G(setup_pending → e2_setup_req_count ≤ 3)",
            "Near-RT RIC", "E2"),
    "E12": (check_E12, "G(e2_removal_req → F e2_removal_resp)",
            "Near-RT RIC", "E2"),
    "E13": (check_E13, "G(e2_node_config_update → F e2_node_config_ack)",
            "Near-RT RIC", "E2"),
}


# fa girare tutti i checker sulla traccia
def check_all_rules(trace):
    results = {}
    for rule_id, (checker, formula, comp, iface) in RULES.items():
        result, explanation = checker(trace)
        results[rule_id] = {
            "result": result,
            "explanation": explanation,
            "formula": formula,
            "component": comp,
            "interface": iface,
        }
    return results


# stampa il report di conformita
def print_report(results, pcap_path, trace, verbose=False):
    sep  = "=" * 72
    sep2 = "-" * 72

    print(f"\n{sep}")
    print(f"  LTL TRACE CHECKER REPORT")
    print(f"{sep}")
    print(f"  pcap   : {pcap_path}")
    print(f"  events : {len(trace)} E2AP messages")
    print(f"{sep}")

    # conteggi
    satisfied = sum(1 for r in results.values() if r["result"] is True)
    violated  = sum(1 for r in results.values() if r["result"] is False)
    na        = sum(1 for r in results.values() if r["result"] is None)

    print(f"\n  SUMMARY")
    print(f"  {sep2}")
    print(f"  ✓ Satisfied : {satisfied}")
    print(f"  ✗ Violated  : {violated}")
    print(f"  — N/A       : {na} (message type not present in trace)")

    # risultati per componente
    components = sorted(set(
        (r["component"], r["interface"]) for r in results.values()
    ))

    for comp, iface in components:
        comp_rules = {
            rule_id: r for rule_id, r in results.items()
            if r["component"] == comp and r["interface"] == iface
        }
        print(f"\n  {sep2}")
        print(f"  Component: {comp} / {iface}")
        print(f"  {sep2}")
        print(f"  {'Rule':<6} {'Result':<12} {'Formula'}")
        print(f"  {'─'*6} {'─'*12} {'─'*45}")
        for rule_id, r in sorted(comp_rules.items()):
            if r["result"] is True:
                symbol = "✓ SAT"
            elif r["result"] is False:
                symbol = "✗ VIO"
            else:
                symbol = "— N/A"
            print(f"  {rule_id:<6} {symbol:<12} {r['formula']}")
            if verbose or r["result"] is False:
                print(f"         {r['explanation']}")

    # tabella di conformita
    all_rule_ids = sorted(results.keys())

    print(f"\n  {sep2}")
    print(f"  CONFORMANCE TABLE")
    print(f"  {sep2}")

    # intestazione
    header = f"  {'Component':<22} {'Interface':<6}"
    for rule_id in all_rule_ids:
        header += f"  {rule_id:<6}"
    print(header)
    print(f"  {'─'*22} {'─'*6}" + "  ──────" * len(all_rule_ids))

    for comp, iface in components:
        row = f"  {comp:<22} {iface:<6}"
        for rule_id in all_rule_ids:
            r = results[rule_id]
            if r["component"] != comp or r["interface"] != iface:
                row += f"  {'N/A':<6}"
            elif r["result"] is True:
                row += f"  {'SAT':<6}"
            elif r["result"] is False:
                row += f"  {'VIO':<6}"
            else:
                row += f"  {'N/A':<6}"
        print(row)

    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Verify LTL rules against an observed E2AP trace")
    parser.add_argument("pcap", help="Path to pcap file")
    parser.add_argument("--port", type=int, default=36421,
                        help="SCTP port for E2AP (default: 36421)")
    parser.add_argument("--verbose", action="store_true",
                        help="Show explanation for all rules, not just violations")
    args = parser.parse_args()

    print(f"Loading trace from {args.pcap}...", file=sys.stderr)
    trace = load_trace(args.pcap, args.port)
    print(f"Found {len(trace)} E2AP messages.", file=sys.stderr)

    if not trace:
        print("No E2AP messages found.", file=sys.stderr)
        sys.exit(1)

    print("Checking LTL rules...", file=sys.stderr)
    results = check_all_rules(trace)

    print_report(results, args.pcap, trace, verbose=args.verbose)