#!/usr/bin/env python3

# legge un pcap con traffico e2ap e controlla ogni messaggio contro un profilo mud
# ogni messaggio viene assegnato al componente giusto in base al tipo, poi guardo se e permesso
# uso: python3 mud_validate_pcap.py e2ap_traffic.pcap mud_near_rt_ric_extended.json
#      python3 mud_validate_pcap.py e2ap_traffic.pcap mud_near_rt_ric_extended.json --verbose

import json
import sys
import argparse
from collections import defaultdict

try:
    import pyshark
except ImportError:
    print("Error: pyshark not installed. Run: pip install pyshark", file=sys.stderr)
    sys.exit(1)


# dai nomi tutti attaccati di tshark ai nomi decenti dei messaggi e2ap
E2AP_MSG_MAP = {
    "e2setuprequest":                       "E2 SETUP REQUEST",
    "e2setupresponse":                      "E2 SETUP RESPONSE",
    "e2setupfailure":                       "E2 SETUP FAILURE",
    "ricsubscriptionrequest":               "RIC SUBSCRIPTION REQUEST",
    "ricsubscriptionresponse":              "RIC SUBSCRIPTION RESPONSE",
    "ricsubscriptionfailure":               "RIC SUBSCRIPTION FAILURE",
    "ricsubscriptiondeleterequest":         "RIC SUBSCRIPTION DELETE REQUEST",
    "ricsubscriptiondeleteresponse":        "RIC SUBSCRIPTION DELETE RESPONSE",
    "ricsubscriptiondeletefailure":         "RIC SUBSCRIPTION DELETE FAILURE",
    "ricsubscriptiondeleterequired":        "RIC SUBSCRIPTION DELETE REQUIRED",
    "ricsubscriptionmodificationrequest":   "RIC SUBSCRIPTION MODIFICATION REQUEST",
    "ricsubscriptionmodificationresponse":  "RIC SUBSCRIPTION MODIFICATION RESPONSE",
    "ricindication":                        "RIC INDICATION",
    "riccontrolrequest":                    "RIC CONTROL REQUEST",
    "riccontrolacknowledge":                "RIC CONTROL ACK",
    "riccontrolacknowledgment":             "RIC CONTROL ACK",
    "riccontrolfailure":                    "RIC CONTROL FAILURE",
    "ricqueryrequest":                      "RIC QUERY REQUEST",
    "ricqueryresponse":                     "RIC QUERY RESPONSE",
    "ricqueryfailure":                      "RIC QUERY FAILURE",
    "ricserviceupdate":                     "RIC SERVICE UPDATE",
    "ricserviceupdateacknowledge":          "RIC SERVICE UPDATE ACK",
    "ricservicequery":                      "RIC SERVICE QUERY",
    "resetrequest":                         "RESET REQUEST",
    "resetresponse":                        "RESET RESPONSE",
    "e2removerequest":                      "E2 REMOVAL REQUEST",
    "e2removeresponse":                     "E2 REMOVAL RESPONSE",
    "e2removefailure":                      "E2 REMOVAL FAILURE",
    "e2connectionupdate":                   "E2 CONNECTION UPDATE",
    "e2nodeconfigupdaterequest":            "E2 NODE CONFIGURATION UPDATE",
    "resourcestatusrequest":                "RESOURCE STATUS REQUEST",
    "resourcestatusresponse":               "RESOURCE STATUS RESPONSE",
    "resourcestatusfailure":                "RESOURCE STATUS FAILURE",
    "resourcestatusupdate":                 "RESOURCE STATUS UPDATE",
    "ueinformationrequest":                 "UE INFORMATION REQUEST",
    "ueinformationresponse":                "UE INFORMATION RESPONSE",
}

# a quale componente/interfaccia appartiene ogni tipo di messaggio se un messaggio sta in piu posti vince il primo
MSG_TO_COMPONENT = {
    # i messaggi di setup sono tra near-rt ric e nodi e2
    "E2 SETUP REQUEST":                     ("Near-RT RIC", "E2"),
    # il nodo e2 avvia il setup, il ric risponde
    "E2 SETUP RESPONSE":                    ("Near-RT RIC", "E2"),
    "E2 SETUP FAILURE":                     ("Near-RT RIC", "E2"),
    "E2 REMOVAL REQUEST":                   ("Near-RT RIC", "E2"),
    "E2 REMOVAL RESPONSE":                  ("Near-RT RIC", "E2"),
    "RESET REQUEST":                        ("Near-RT RIC", "E2"),
    "RESET RESPONSE":                       ("Near-RT RIC", "E2"),
    "E2 NODE CONFIGURATION UPDATE":         ("Near-RT RIC", "E2"),
    "RIC SERVICE UPDATE":                   ("Near-RT RIC", "E2"),
    "RIC SERVICE UPDATE ACK":               ("Near-RT RIC", "E2"),
    # le subscription le gestisce xapp kpm (di default) o xapp rc
    "RIC SUBSCRIPTION REQUEST":             ("xApp KPM", "E2"),
    "RIC SUBSCRIPTION RESPONSE":            ("xApp KPM", "E2"),
    "RIC SUBSCRIPTION FAILURE":             ("xApp KPM", "E2"),
    "RIC SUBSCRIPTION DELETE REQUEST":      ("xApp KPM", "E2"),
    "RIC SUBSCRIPTION DELETE RESPONSE":     ("xApp KPM", "E2"),
    "RIC SUBSCRIPTION DELETE REQUIRED":     ("xApp KPM", "E2"),
    "RIC SUBSCRIPTION MODIFICATION REQUEST":("xApp KPM", "E2"),
    "RIC SUBSCRIPTION MODIFICATION RESPONSE":("xApp KPM", "E2"),
    # l'indication e di xapp kpm (REPORT) o xapp rc (INSERT)
    "RIC INDICATION":                       ("xApp KPM", "E2"),
    # i control li fa xapp rc
    "RIC CONTROL REQUEST":                  ("xApp RC", "E2"),
    "RIC CONTROL ACK":                      ("xApp RC", "E2"),
    "RIC CONTROL FAILURE":                  ("xApp RC", "E2"),
    # le query sono del near-rt ric
    "RIC QUERY REQUEST":                    ("Near-RT RIC", "E2"),
    "RIC QUERY RESPONSE":                   ("Near-RT RIC", "E2"),
    "RIC QUERY FAILURE":                    ("Near-RT RIC", "E2"),
}


# tira fuori i messaggi e2ap dal pcap tshark trova e nomina i frame noti, poi i pacchetti uguali li riconosco confrontando i byte
def extract_e2ap_messages(pcap_path, e2ap_port=36421):
    import subprocess
    from scapy.all import rdpcap, SCTP, SCTPChunkData, bytes_hex

    # 1. numeri dei frame e2ap da tshark
    cmd = [
        "tshark", "-r", pcap_path,
        "-d", f"sctp.port=={e2ap_port},e2ap",
        "-Y", "e2ap",
        "-T", "fields",
        "-e", "frame.number",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    e2ap_frames = set()
    for line in result.stdout.strip().split("\n"):
        if line.strip().isdigit():
            e2ap_frames.add(int(line.strip()))

    # 2. per ogni frame noto capisco il tipo di messaggio
    frame_to_msg = {}
    for fn in sorted(e2ap_frames):
        cmd2 = [
            "tshark", "-r", pcap_path,
            "-d", f"sctp.port=={e2ap_port},e2ap",
            "-Y", f"frame.number=={fn}",
            "-V",
        ]
        result2 = subprocess.run(cmd2, capture_output=True, text=True)
        msg_type = None
        for line in result2.stdout.split("\n"):
            s = line.strip()
            if s.startswith("E2setupRequest"):
                msg_type = "E2 SETUP REQUEST"; break
            elif s.startswith("E2setupResponse"):
                msg_type = "E2 SETUP RESPONSE"; break
            elif s.startswith("RICsubscriptionRequest"):
                msg_type = "RIC SUBSCRIPTION REQUEST"; break
            elif s.startswith("RICsubscriptionResponse"):
                msg_type = "RIC SUBSCRIPTION RESPONSE"; break
            elif s.startswith("RICsubscriptionDeleteRequest"):
                msg_type = "RIC SUBSCRIPTION DELETE REQUEST"; break
            elif s.startswith("RICsubscriptionDeleteResponse"):
                msg_type = "RIC SUBSCRIPTION DELETE RESPONSE"; break
            elif s.startswith("RICindication"):
                msg_type = "RIC INDICATION"; break
            elif s.startswith("RICcontrolRequest"):
                msg_type = "RIC CONTROL REQUEST"; break
            elif s.startswith("ResetRequest"):
                msg_type = "RESET REQUEST"; break
            elif s.startswith("ResetResponse"):
                msg_type = "RESET RESPONSE"; break
            elif s.startswith("E2RemovalRequest"):
                msg_type = "E2 REMOVAL REQUEST"; break
            elif s.startswith("E2RemovalResponse"):
                msg_type = "E2 REMOVAL RESPONSE"; break
        frame_to_msg[fn] = msg_type or "UNKNOWN"

    # 3. scapy legge tutti i pacchetti
    try:
        all_pkts = rdpcap(pcap_path)
    except Exception as e:
        print(f"Error reading pcap with scapy: {e}", file=sys.stderr)
        sys.exit(1)

    # 4. dai frame e2ap noti costruisco mappa byte->tipo messaggio
    payload_to_msg = {}
    for i, pkt in enumerate(all_pkts):
        frame_num = i + 1
        if frame_num in e2ap_frames and SCTPChunkData in pkt:
            payload = bytes(pkt[SCTPChunkData].data)
            payload_to_msg[payload] = frame_to_msg[frame_num]

    # 5. scorro tutti i pacchetti sctp e li riconosco dai byte
    messages = []
    for i, pkt in enumerate(all_pkts):
        frame_num = i + 1

        if SCTP not in pkt:
            continue

        sctp_layer = pkt[SCTP]
        if (sctp_layer.dport != e2ap_port and
                sctp_layer.sport != e2ap_port):
            continue

        if SCTPChunkData not in pkt:
            continue

        payload = bytes(pkt[SCTPChunkData].data)
        if not payload:
            continue

        # Determine message type by payload match
        msg_type = payload_to_msg.get(payload)
        if not msg_type:
            # Try partial match on first 8 bytes (procedure code)
            for known_payload, known_msg in payload_to_msg.items():
                if payload[:8] == known_payload[:8]:
                    msg_type = known_msg
                    break

        if not msg_type:
            continue

        src = pkt['IP'].src if pkt.haslayer('IP') else "unknown"
        dst = pkt['IP'].dst if pkt.haslayer('IP') else "unknown"

        messages.append({
            "packet_num": frame_num,
            "time": float(pkt.time),
            "src": src,
            "dst": dst,
            "protocol": 132,
            "src_port": sctp_layer.sport,
            "dst_port": sctp_layer.dport,
            "msg_type": msg_type,
        })

    return messages

# carica il profilo mud dal json
def load_mud_profile(mud_path):
    with open(mud_path) as f:
        return json.load(f)

# prende tutte le coppie componente/interfaccia che ci sono nel profilo
def get_all_components(mud_profile):
    components = []
    for comp_entry in mud_profile.get("oran-extension", {}).get("components", []):
        comp = comp_entry.get("component")
        iface = comp_entry.get("interface")
        if comp and iface:
            components.append((comp, iface))
    return components

# per un componente/interfaccia prende i messaggi permessi (inviati/ricevuti), le transizioni e gli stati
def get_authorized_messages(mud_profile, component, interface):
    comp_key = (component.lower()
                .replace(" ", "-")
                .replace("/", "-")
                + "-" + interface.lower())

    authorized = {
        "sent": set(),
        "received": set(),
        "transitions": [],
        "states": set(),
    }

    acls = (mud_profile.get("ietf-access-control-list:access-lists") or {})
    acl_list = acls.get("acl") or []

    for acl in acl_list:
        name = acl.get("name", "").lower()
        if not (name == f"from-{comp_key}" or name == f"to-{comp_key}"):
            continue
        # from- = inviati, to- = ricevuti
        direction = "sent" if name.startswith("from-") else "received"

        for ace in acl.get("aces", {}).get("ace", []):
            matches = ace.get("matches", {})
            oran = matches.get("oran-extension", {})

            for msg in oran.get("authorized-message-types", []):
                authorized[direction].add(msg.strip().upper())

            for t in oran.get("transitions", []):
                msg_list = oran.get("authorized-message-types", [])
                for m in msg_list:
                    authorized["transitions"].append({
                        "msg": m.strip().upper(),
                        "from": t.get("from", ""),
                        "to": t.get("to", ""),
                    })
                    authorized["states"].add(t.get("from", ""))
                    authorized["states"].add(t.get("to", ""))
    # aggiungo anche gli stati elencati nel componente
    for comp_entry in mud_profile.get("oran-extension", {}).get("components", []):
        if (comp_entry.get("component") == component and
                comp_entry.get("interface") == interface):
            for s in comp_entry.get("states", []):
                authorized["states"].add(s)

    return authorized

# controlla ogni messaggio, lo assegna a un componente e verifica se e permesso e se rispetta la fsm, ritorna un risultato per ogni messaggio
def validate_all_components(messages, mud_profile):
    # mi carico prima i messaggi permessi di tutti i componenti
    all_components = get_all_components(mud_profile)
    auth_cache = {}
    for comp, iface in all_components:
        auth_cache[(comp, iface)] = get_authorized_messages(mud_profile, comp, iface)

    # stato della fsm per ogni componente, parto dallo stato iniziale giusto
    states = {}
    for comp, iface in all_components:
        auth = auth_cache[(comp, iface)]
        # il near-rt ric su e2 parte da SCTP_ESTABLISHED perche l'handshake sctp avviene prima dei messaggi e2ap e nel pcap non si vede
        if comp == "Near-RT RIC" and iface == "E2":
            if "SCTP_ESTABLISHED" in auth["states"]:
                states[(comp, iface)] = "SCTP_ESTABLISHED"
            else:
                states[(comp, iface)] = list(auth["states"])[0] if auth["states"] else "UNKNOWN"
        elif "IDLE" in auth["states"]:
            states[(comp, iface)] = "IDLE"
        elif "UNINITIALIZED" in auth["states"]:
            states[(comp, iface)] = "UNINITIALIZED"
        else:
            initial = list(auth["states"])[0] if auth["states"] else "UNKNOWN"
            states[(comp, iface)] = initial

    # per ogni componente, mappa messaggio -> transizioni (da_stato, a_stato)
    transition_maps = {}
    for comp, iface in all_components:
        tmap = defaultdict(list)
        for t in auth_cache[(comp, iface)]["transitions"]:
            if t["msg"]:
                tmap[t["msg"]].append((t["from"], t["to"]))
        transition_maps[(comp, iface)] = tmap

    results = []

    for msg in messages:
        msg_upper = msg["msg_type"].upper()

        # assegno il messaggio al suo componente
        comp_iface = MSG_TO_COMPONENT.get(msg_upper)

        # se non e nella mappa provo a vedere chi lo autorizza
        if not comp_iface:
            for (comp, iface), auth in auth_cache.items():
                if msg_upper in auth["sent"] or msg_upper in auth["received"]:
                    comp_iface = (comp, iface)
                    break

        # se proprio non lo trovo lo segno come sconosciuto e lo nego
        if not comp_iface or comp_iface not in auth_cache:
            results.append({
                "packet_num": msg["packet_num"],
                "time": msg["time"],
                "msg_type": msg_upper,
                "component": "Unknown",
                "interface": "E2",
                "current_state": "N/A",
                "violations": [f"No component found for message type '{msg_upper}'"],
                "verdict": "DENY",
            })
            continue

        comp, iface = comp_iface
        auth = auth_cache[comp_iface]
        current_state = states[comp_iface]
        tmap = transition_maps[comp_iface]

        result = {
            "packet_num": msg["packet_num"],
            "time": msg["time"],
            "msg_type": msg_upper,
            "component": comp,
            "interface": iface,
            "current_state": current_state,
            "violations": [],
            "verdict": "ALLOW",
        }

        # il protocollo deve essere sctp (132)
        if msg["protocol"] != 132:
            result["violations"].append(
                f"Protocol {msg['protocol']} not authorized (expected SCTP=132)")

        # il messaggio deve essere permesso in almeno una direzione
        if msg_upper not in auth["sent"] and msg_upper not in auth["received"]:
            result["violations"].append(
                f"Message type '{msg_upper}' not authorized for {comp}/{iface}")

        # controllo la transizione fsm: lo stato attuale deve essere tra quelli validi
        if msg_upper in tmap:
            valid_from = [t[0] for t in tmap[msg_upper]]
            if current_state not in valid_from:
                result["violations"].append(
                    f"FSM violation: '{msg_upper}' not valid in state "
                    f"'{current_state}' (valid from: {valid_from})")
            else:
                # se va bene aggiorno lo stato
                for from_s, to_s in tmap[msg_upper]:
                    if from_s == current_state:
                        states[comp_iface] = to_s
                        result["new_state"] = to_s
                        break

        if result["violations"]:
            result["verdict"] = "DENY"

        results.append(result)

    return results

# stampa il report diviso per componente
def print_report(results, mud_path, pcap_path):
    sep  = "=" * 70
    sep2 = "─" * 70

    total   = len(results)
    allowed = sum(1 for r in results if r["verdict"] == "ALLOW")
    denied  = sum(1 for r in results if r["verdict"] == "DENY")

    print(f"\n{sep}")
    print(f"  MUD PROFILE VALIDATION REPORT")
    print(f"{sep}")
    print(f"  pcap    : {pcap_path}")
    print(f"  profile : {mud_path}")
    print(f"{sep}")
    print(f"\n  OVERALL SUMMARY")
    print(f"  {sep2}")
    print(f"  Total E2AP messages : {total}")
    print(f"  ✓ ALLOW             : {allowed}  ({allowed/total*100:.1f}%)" if total else "")
    print(f"  ✗ DENY              : {denied}  ({denied/total*100:.1f}%)" if total else "")

    by_component = defaultdict(list)
    for r in results:
        by_component[(r["component"], r["interface"])].append(r)

    for (comp, iface), comp_results in sorted(by_component.items()):
        comp_total   = len(comp_results)
        comp_allowed = sum(1 for r in comp_results if r["verdict"] == "ALLOW")
        comp_denied  = sum(1 for r in comp_results if r["verdict"] == "DENY")

        print(f"\n  {sep2}")
        print(f"  Component: {comp} / {iface}")
        print(f"  {sep2}")
        print(f"  Messages : {comp_total}  |  "
              f"✓ {comp_allowed} ALLOW  |  ✗ {comp_denied} DENY")

        # conto allow/deny per tipo di messaggio
        msg_counts = defaultdict(lambda: {"allow": 0, "deny": 0})
        for r in comp_results:
            if r["verdict"] == "ALLOW":
                msg_counts[r["msg_type"]]["allow"] += 1
            else:
                msg_counts[r["msg_type"]]["deny"] += 1

        print(f"\n  {'Message Type':<45} {'Allow':>6} {'Deny':>6}")
        print(f"  {'─'*45} {'─'*6} {'─'*6}")
        for msg_type, counts in sorted(msg_counts.items()):
            print(f"  {msg_type:<45} {counts['allow']:>6} {counts['deny']:>6}")

        # mostro le violazioni di questo componente (max 10)
        violations = [r for r in comp_results if r["verdict"] == "DENY"]
        if violations:
            print(f"\n  VIOLATIONS ({len(violations)})")
            for r in violations[:10]:
                print(f"\n  Packet #{r['packet_num']}  t={r['time']:.3f}s")
                print(f"  Message : {r['msg_type']}")
                print(f"  State   : {r['current_state']}")
                for v in r["violations"]:
                    print(f"  ✗ {v}")

    # tabella finale
    print(f"\n  {sep2}")
    print(f"  CONFORMANCE SUMMARY BY COMPONENT")
    print(f"  {sep2}")
    print(f"  {'Component':<20} {'Interface':<8} {'Messages':>9} "
          f"{'Allow':>7} {'Deny':>7} {'Compliant':>10}") # un componente e "compliant" se non ha deny
    print(f"  {'─'*20} {'─'*8} {'─'*9} {'─'*7} {'─'*7} {'─'*10}")

    for (comp, iface), comp_results in sorted(by_component.items()):
        comp_total   = len(comp_results)
        comp_allowed = sum(1 for r in comp_results if r["verdict"] == "ALLOW")
        comp_denied  = sum(1 for r in comp_results if r["verdict"] == "DENY")
        compliant    = "YES" if comp_denied == 0 else "NO"
        print(f"  {comp:<20} {iface:<8} {comp_total:>9} "
              f"{comp_allowed:>7} {comp_denied:>7} {compliant:>10}")

    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Validate E2AP pcap traffic against a MUD profile")
    parser.add_argument("pcap", help="Path to pcap file")
    parser.add_argument("mud",  help="Path to MUD profile JSON")
    parser.add_argument("--port", type=int, default=36421,
                        help="SCTP port for E2AP (default: 36421)")
    parser.add_argument("--verbose", action="store_true",
                        help="Show all packets including allowed ones")
    args = parser.parse_args()

    print(f"Reading pcap: {args.pcap} ...", file=sys.stderr)
    messages = extract_e2ap_messages(args.pcap, e2ap_port=args.port)
    print(f"Found {len(messages)} E2AP messages.", file=sys.stderr)

    if not messages:
        print("No E2AP messages found.", file=sys.stderr)
        sys.exit(1)

    print(f"Loading MUD profile: {args.mud} ...", file=sys.stderr)
    mud_profile = load_mud_profile(args.mud)

    print(f"Validating messages against all components...", file=sys.stderr)
    results = validate_all_components(messages, mud_profile)

    print_report(results, args.mud, args.pcap)