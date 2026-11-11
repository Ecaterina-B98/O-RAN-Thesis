#!/usr/bin/env python3

# confronta uno o piu profili mud con il ground truth e da un punteggio di completezza
# per messaggi, servizi e stati uso la similarita di jaccard, per la rete solo si/no
# pesi: messaggi (inviati+ricevuti) 40%, servizi 20%, stati 20%, rete (protocollo+porta) 20%
# uso: python3 mud_compare.py profilo1.json profilo2.json   (di default prova tutti i componenti)
#      python3 mud_compare.py --single --component "xApp KPM" --interface E2 profilo1.json
#      python3 mud_compare.py --list-components   (stampa i componenti disponibili)

import json
import sys

# ground truth: per ogni componente e interfaccia i messaggi inviati/ricevuti e gli stati attesi
# None = il componente non usa quell'interfaccia

GROUND_TRUTH = {
    "O-DU": {
        "E2": {
            "sent": [
                "SCTP INIT", "E2 SETUP REQUEST", "RIC SUBSCRIPTION RESPONSE",
                "RIC INDICATION", "RESET REQUEST", "RESET RESPONSE",
                "E2 REMOVAL REQUEST", "E2 REMOVAL RESPONSE",
            ],
            "received": [
                "E2 SETUP RESPONSE", "RIC SUBSCRIPTION REQUEST",
                "RIC CONTROL REQUEST", "RESET REQUEST", "RESET RESPONSE",
                "E2 REMOVAL REQUEST", "E2 REMOVAL RESPONSE",
            ],
            "service_types": [],
            "states": [
                "UNINITIALIZED", "SCTP_ESTABLISHED", "E2_SETUP_PENDING",
                "OPERATIONAL", "WAITING_FOR_RIC_CONTROL", "RESETTING", "REMOVING",
            ],
        },
        "O1": {
            "sent": [
                "o1Registration", "notifyHeartbeat", "notifyMOIChanges",
                "notifyFileReady", "notifyNewAlarm",
                "downloadFile notification", "Software Activation (Reset)",
            ],
            "received": [
                "Power-up or First Start-up", "NETCONF Session Establishment",
                "NETCONF get/edit-config", "software management commands",
                "Reset Completion",
            ],
            "service_types": [],
            "states": [
                "UNINITIALIZED", "INITIALIZING", "REGISTERING",
                "MANAGED", "SOFTWARE_MANAGEMENT", "RESETTING",
            ],
        },
        "A1": None,
    },
    "O-CU-CP": {
        "E2": {
            "sent": [
                "SCTP connection establishment", "E2 SETUP REQUEST",
                "RIC SUBSCRIPTION RESPONSE", "RIC INDICATION",
                "RESET REQUEST", "RESET RESPONSE",
                "E2 REMOVAL REQUEST", "E2 REMOVAL RESPONSE", "RIC SERVICE UPDATE",
            ],
            "received": [
                "SCTP connection establishment", "E2 SETUP RESPONSE",
                "RIC SUBSCRIPTION REQUEST", "RIC CONTROL REQUEST",
                "RESET REQUEST", "RESET RESPONSE",
                "E2 REMOVAL REQUEST", "E2 REMOVAL RESPONSE",
            ],
            "service_types": [],
            "states": [
                "UNINITIALIZED", "SCTP_ESTABLISHED", "E2_SETUP_PENDING",
                "OPERATIONAL", "WAITING_FOR_RIC_CONTROL", "RESETTING", "REMOVING",
            ],
        },
        "O1": {
            "sent": [
                "o1Registration", "notifyHeartbeat", "notifyNewAlarm",
                "notifyFileReady", "downloadFile notification",
                "Software Activation (Reset)",
            ],
            "received": [
                "Power-up or First Start-up", "NETCONF Session Establishment",
                "NETCONF get/edit-config", "software management commands",
                "Reset Completion",
            ],
            "service_types": [],
            "states": [
                "UNINITIALIZED", "INITIALIZING", "REGISTERING",
                "MANAGED", "SOFTWARE_MANAGEMENT", "RESETTING",
            ],
        },
        "A1": None,
    },
    "O-CU-UP": {
        "E2": {
            "sent": [
                "SCTP connection establishment", "E2 SETUP REQUEST",
                "RIC SUBSCRIPTION RESPONSE", "RIC INDICATION",
                "RESET REQUEST", "RESET RESPONSE",
                "E2 REMOVAL REQUEST", "E2 REMOVAL RESPONSE", "RIC SERVICE UPDATE",
            ],
            "received": [
                "SCTP connection establishment", "E2 SETUP RESPONSE",
                "RIC SUBSCRIPTION REQUEST", "RIC CONTROL REQUEST",
                "RESET REQUEST", "RESET RESPONSE",
                "E2 REMOVAL REQUEST", "E2 REMOVAL RESPONSE",
            ],
            "service_types": [],
            "states": [
                "UNINITIALIZED", "SCTP_ESTABLISHED", "E2_SETUP_PENDING",
                "OPERATIONAL", "WAITING_FOR_RIC_CONTROL", "RESETTING", "REMOVING",
            ],
        },
        "O1": {
            "sent": [
                "o1Registration", "notifyHeartbeat", "notifyNewAlarm",
                "notifyFileReady", "downloadFile notification",
                "Software Activation (Reset)",
            ],
            "received": [
                "Power-up or First Start-up", "NETCONF Session Establishment",
                "NETCONF get/edit-config", "software management commands",
                "Reset Completion",
            ],
            "service_types": [],
            "states": [
                "UNINITIALIZED", "INITIALIZING", "REGISTERING",
                "MANAGED", "SOFTWARE_MANAGEMENT", "RESETTING",
            ],
        },
        "A1": None,
    },
    "Near-RT RIC": {
        "E2": {
            "sent": [
                "RIC SUBSCRIPTION REQUEST", "RIC CONTROL REQUEST",
                "RIC QUERY REQUEST", "RESET REQUEST", "RESET RESPONSE",
                "E2 REMOVAL REQUEST", "E2 REMOVAL RESPONSE", "RIC SERVICE QUERY",
            ],
            "received": [
                "SCTP connection establishment", "E2 SETUP REQUEST",
                "RIC INDICATION", "RIC CONTROL ACK", "RIC CONTROL FAILURE",
                "RIC QUERY RESPONSE", "RIC QUERY FAILURE",
                "RESET REQUEST", "RESET RESPONSE",
                "E2 REMOVAL REQUEST", "E2 REMOVAL RESPONSE", "RIC SERVICE UPDATE",
            ],
            "service_types": [],
            "states": [
                "UNINITIALIZED", "SCTP_ESTABLISHED", "OPERATIONAL",
                "WAITING_FOR_CONTROL_ACK", "WAITING_FOR_QUERY_RESPONSE",
                "RESETTING", "REMOVING",
            ],
        },
        "O1": {
            "sent": [
                "o1Registration", "notifyNewAlarm", "notifyMOIChanges",
            ],
            "received": [
                "Power-up", "NETCONF Session Establishment",
                "NETCONF get/edit-config", "software management commands",
                "Reset Completion",
            ],
            "service_types": [],
            "states": [
                "UNINITIALIZED", "INITIALIZING", "REGISTERING",
                "MANAGED", "RESETTING",
            ],
        },
        "A1": {
            "sent": [
                "A1 interface connection establishment",
                "Service access authorization",
                "Notify policy status", "Query EI type identifiers",
                "Query EI job", "Request training request",
            ],
            "received": [
                "A1 interface connection establishment",
                "Service access authorization",
                "Query policy type identifiers request",
                "Create policy", "Update policy", "Delete policy",
                "Deliver EI job result", "Request training request",
                "Near-RT RIC Restart",
            ],
            "service_types": [],
            "states": ["UNINITIALIZED", "A1_TNL_ESTABLISHED", "OPERATIONAL"],
        },
    },
    "xApp KPM": {
        "E2": {
            "sent": [
                "RIC SUBSCRIPTION REQUEST",
                "RIC SUBSCRIPTION MODIFICATION REQUEST",
                "RIC SUBSCRIPTION DELETE REQUEST",
            ],
            "received": [
                "RIC SUBSCRIPTION RESPONSE", "RIC SUBSCRIPTION FAILURE",
                "RIC INDICATION", "RIC SUBSCRIPTION MODIFICATION RESPONSE",
                "RIC SUBSCRIPTION DELETE RESPONSE", "RESET REQUEST",
            ],
            "service_types": [],
            "states": [
                "IDLE", "SUBSCRIPTION_PENDING", "SUBSCRIBED",
                "MODIFICATION_PENDING", "DELETION_PENDING",
            ],
        },
        "O1": None,
        "A1": {
            "sent": [
                "Create EI job", "Delete EI job", "Request training request",
            ],
            "received": [
                "Service access authorization", "Create policy", "Update policy",
                "Delete policy", "Deliver EI job result",
                "Notify AI/ML model training job status", "Near-RT RIC Restart",
            ],
            "service_types": [],
            "states": [
                "UNINITIALIZED", "A1_AUTHORIZED", "POLICY_ENFORCED",
                "EI_JOB_ACTIVE", "ML_TRAINING_ACTIVE",
            ],
        },
    },
    "xApp RC": {
        "E2": {
            "sent": [
                "RIC SUBSCRIPTION REQUEST", "RIC CONTROL REQUEST",
                "RIC QUERY REQUEST", "RIC SUBSCRIPTION DELETE REQUEST",
            ],
            "received": [
                "RIC SUBSCRIPTION RESPONSE", "RIC SUBSCRIPTION FAILURE",
                "RIC INDICATION", "RIC CONTROL ACK", "RIC CONTROL FAILURE",
                "RIC QUERY RESPONSE", "RIC SUBSCRIPTION DELETE RESPONSE",
            ],
            "service_types": [],
            "states": [
                "IDLE", "SUBSCRIPTION_PENDING", "SUBSCRIBED",
                "INSERT_WAITING", "CONTROL_PENDING", "QUERY_PENDING", "DELETION_PENDING",
            ],
        },
        "O1": None,
        "A1": {
            "sent": [
                "Create EI job", "Delete EI job", "Request training request",
            ],
            "received": [
                "Service access authorization", "Create policy", "Update policy",
                "Delete policy", "Deliver EI job result",
                "Notify AI/ML model training job status", "Near-RT RIC Restart",
            ],
            "service_types": [],
            "states": [
                "UNINITIALIZED", "A1_AUTHORIZED", "POLICY_MANAGED",
                "EI_JOB_ACTIVE", "ML_TRAINING_ACTIVE",
            ],
        },
    },
    "Non-RT RIC": {
        "E2": None,
        "O1": None,
        "A1": {
            "sent": [
                "A1 interface connection establishment",
                "Service access authorization",
                "Query policy type identifiers request",
                "Create policy", "Update policy", "Delete policy",
                "Deliver EI job result", "Request training request",
                "Non-RT RIC Restart",
            ],
            "received": [
                "A1 interface connection establishment",
                "Service access authorization",
                "Notify policy status", "Query EI type identifiers",
                "Query EI job", "Request training request",
                "Non-RT RIC Restart",
            ],
            "service_types": [],
            "states": ["UNINITIALIZED", "A1_TNL_ESTABLISHED", "OPERATIONAL"],
        },
    },
    "SMO": {
        "E2": None,
        "O1": {
            "sent": [
                "Management Service Initialization",
                "NETCONF get/edit-config", "software management commands",
                "NETCONF close-session",
            ],
            "received": [
                "o1Registration", "notifyNewAlarm", "notifyMOIChanges",
                "notifyFileReady", "notifyHeartbeat",
                "downloadFile notification", "softwareActivate notification",
                "NETCONF rpc-reply <OK>",
            ],
            "service_types": [],
            "states": [
                "UNINITIALIZED", "WAITING_FOR_REGISTRATION",
                "OPERATIONAL", "SOFTWARE_MANAGEMENT", "TERMINATING",
            ],
        },
        "A1": None,
    },
}

DEFAULT_COMPONENT = "xApp KPM"
DEFAULT_INTERFACE = "E2"


# funzioni helpers

# tutto maiuscolo e senza spazi ai lati cosi i confronti non sbagliano
def normalize(s):
    return s.strip().upper()

# jaccard = elementi in comune / elementi totali. se sono vuoti tutti e due vale 1
def jaccard(set_a, set_b):
    a = set(set_a)
    b = set(set_b)
    if not a and not b:
        return 1.0
    intersection = len(a & b)
    union = len(a | b)
    return intersection / union if union > 0 else 0.0


# se nelle regole c'e oran-extension e un profilo fsm/llm, altrimenti e mudgee
def detect_profile_type(profile):
    acls = (profile.get("ietf-access-control-list:access-lists") or
            profile.get("ietf-access-control-list:acls") or
            profile.get("access-lists") or {})
    acl_list = acls.get("acl") or acls.get("access-list") or []
    for acl in acl_list:
        for ace in acl.get("aces", {}).get("ace", []):
            if ("oran-extension" in ace.get("matches", {}) or
                    "oran-extension" in ace):
                return "fsm"
    return "mudgee"


# estrazione dei dati dai profili
 
# mudgee non ha messaggi, guardo solo se ci sono protocollo sctp (132) e porta
def extract_mudgee_messages(profile):
    result = {
        "from_device": [], "to_device": [],
        "service_types": [], "states": [],
        "has_protocol": False, "has_port": False,
        "notes": ["MUDgee profile does not contain message types — "
                  "it only captures network-level information (protocol and port)."]
    }
    acls = (profile.get("ietf-access-control-list:access-lists") or
            profile.get("ietf-access-control-list:acls") or
            profile.get("access-lists") or {})
    acl_list = acls.get("acl") or acls.get("access-list") or []
    for acl in acl_list:
        for ace in acl.get("aces", {}).get("ace", []):
            matches = ace.get("matches", {})
            ipv4 = matches.get("ipv4", {})
            sctp = matches.get("sctp", {})
            if ipv4.get("protocol") == 132 or matches.get("protocol") == 132:
                result["has_protocol"] = True
            if sctp.get("destination-port") or sctp.get("source-port"):
                result["has_port"] = True
    return result

# prende messaggi, servizi e stati da un profilo fsm/llm
# se passo componente e interfaccia guarda solo le acl di quella coppia
# (serve per i profili con tanti componenti dentro)
def extract_fsm_mud_messages(profile, filter_component=None, filter_interface=None):
    result = {
        "from_device": [], "to_device": [],
        "service_types": [], "states": [],
        "has_protocol": False, "has_port": False,
        "notes": []
    }
    acls = (profile.get("ietf-access-control-list:access-lists") or
            profile.get("ietf-access-control-list:acls") or
            profile.get("access-lists") or {})
    acl_list = acls.get("acl") or acls.get("access-list") or []

   # chiave tipo "xapp-kpm-e2" per trovare le acl giuste
    if filter_component and filter_interface:
        comp_key = (filter_component.lower()
                    .replace(" ", "-")
                    .replace("/", "-")
                    + "-" + filter_interface.lower())
    else:
        comp_key = None

    for acl in acl_list:
        name = acl.get("name", "")

        # salto le acl che non sono from-chiave o to-chiave
        if comp_key:
            if not (name.lower() == f"from-{comp_key}" or name.lower() == f"to-{comp_key}"):
                continue

        for ace in acl.get("aces", {}).get("ace", []):
            matches = ace.get("matches", {})
            ipv4 = matches.get("ipv4", {})
            oran = (matches.get("oran-extension") or
                    ace.get("oran-extension") or {})

            proto = (ipv4.get("protocol") or
                     matches.get("protocol") or
                     matches.get("ip-protocol"))
            if proto == 132:
                result["has_protocol"] = True

            sctp = matches.get("sctp", {})
            if sctp.get("destination-port") or sctp.get("source-port"):
                result["has_port"] = True

            if oran:
                msg_types = (oran.get("authorized-message-types") or
                             oran.get("authorized-e2ap-messages") or [])
                for msg in msg_types:
                    m = normalize(msg)
                    if name.lower().startswith("from-"):
                        result["from_device"].append(m)
                    elif name.lower().startswith("to-"):
                        result["to_device"].append(m)

                # tipi di servizio
                svc = (oran.get("service-type") or
                       oran.get("authorized-ric-services") or [])
                if isinstance(svc, str):
                    svc = [svc]
                for s in svc:
                    sn = normalize(s)
                    if sn not in result["service_types"]:
                        result["service_types"].append(sn)

                # stati presi dalle transizioni (sia from che to)
                for t in oran.get("transitions", []):
                    for key in ["from", "to"]:
                        state = t.get(key, "")
                        if state and normalize(state) not in [
                                normalize(x) for x in result["states"]]:
                            result["states"].append(state)

    # prendo gli stati anche dall'oran-extension principale se il profilo ha piu componenti uso solo quello giusto
    root_oran = profile.get("oran-extension", {})
    components_list = root_oran.get("components", [])
    if components_list and filter_component and filter_interface:
        # Multi-component profile: find matching component entry
        for comp_entry in components_list:
            if (comp_entry.get("component") == filter_component and
                    comp_entry.get("interface") == filter_interface):
                for state in comp_entry.get("states", []):
                    if normalize(state) not in [normalize(x) for x in result["states"]]:
                        result["states"].append(state)
                break
    else:
        for state in root_oran.get("states", []):
            if normalize(state) not in [normalize(x) for x in result["states"]]:
                result["states"].append(state)

    # servizi supportati dall'oran-extension principale
    svc_support = root_oran.get("service-support", {})
    if isinstance(svc_support, dict):
        for svc, supported in svc_support.items():
            if supported and normalize(svc) not in result["service_types"]:
                result["service_types"].append(normalize(svc))
    supported_svcs = root_oran.get("supported-services", [])
    for svc in supported_svcs:
        if normalize(svc) not in result["service_types"]:
            result["service_types"].append(normalize(svc))

    return result


# calcolo del punteggio

# confronta quello che ho estratto con il ground truth e calcola i punteggi
def evaluate(profile_messages, profile_name, component, interface):
    gt_entry = GROUND_TRUTH.get(component, {}).get(interface)
    if gt_entry is None:
        print(f"  Note: {component} does not use {interface} — skipping.")
        return None

    gt_sent  = set(normalize(m) for m in gt_entry.get("sent", []))
    gt_recv  = set(normalize(m) for m in gt_entry.get("received", []))
    gt_svc   = set(normalize(s) for s in gt_entry.get("service_types", []))
    gt_states = set(normalize(s) for s in gt_entry.get("states", []))

    p_from   = set(profile_messages["from_device"])
    p_to     = set(profile_messages["to_device"])
    p_svc    = set(normalize(s) for s in profile_messages.get("service_types", []))
    p_states = set(normalize(s) for s in profile_messages.get("states", []))

    # Jaccard per dimensione
    j_sent   = jaccard(gt_sent,   p_from)
    j_recv   = jaccard(gt_recv,   p_to)
    j_msg    = (j_sent + j_recv) / 2
    j_svc    = jaccard(gt_svc,    p_svc)   if gt_svc    else 1.0
    j_states = jaccard(gt_states, p_states) if gt_states else 1.0

    # rete: mezzo punto per il protocollo e mezzo per la porta
    has_protocol = profile_messages.get("has_protocol", False)
    has_port     = profile_messages.get("has_port", False)
    net_score    = ((1 if has_protocol else 0) + (1 if has_port else 0)) / 2

    # punteggio finale con i pesi
    composite = (
        j_msg    * 0.40 +
        j_svc    * 0.20 +
        j_states * 0.20 +
        net_score * 0.20
    ) * 100

    # per ogni parte: present / missing / extra
    def pme(gt, p):
        return sorted(gt & p), sorted(gt - p), sorted(p - gt)

    sp, sm, se = pme(gt_sent,   p_from)
    rp, rm, re = pme(gt_recv,   p_to)
    vp, vm, ve = pme(gt_svc,    p_svc)
    tp, tm, te = pme(gt_states, p_states)

    return {
        "profile_name": profile_name,
        "component":    component,
        "interface":    interface,
        "jaccard": {
            "sent":   j_sent,
            "recv":   j_recv,
            "msg_avg": j_msg,
            "service_types": j_svc,
            "states": j_states,
        },
        "sent":   {"present": sp, "missing": sm, "extra": se},
        "recv":   {"present": rp, "missing": rm, "extra": re},
        "svc":    {"present": list(vp), "missing": list(vm), "extra": list(ve)},
        "states": {"present": list(tp), "missing": list(tm), "extra": list(te)},
        "network": {
            "has_protocol": has_protocol,
            "has_port":     has_port,
            "score":        net_score * 100,
        },
        "composite_score": round(composite, 1),
        "notes": profile_messages.get("notes", []),
    }


# stampa report

def fmt(lst):
    return lst if lst else ["—"]


def print_report(r):
    if r is None:
        return
    sep = "─" * 66
    print(f"\n{sep}")
    print(f"  Profile   : {r['profile_name']}")
    print(f"  Component : {r['component']}  |  Interface : {r['interface']}")
    print(sep)

    j = r["jaccard"]

    # Dimension scores
    print(f"\n  DIMENSION SCORES  (Jaccard where applicable)")
    print(f"    Message types sent     : {j['sent']*100:5.1f}%  (Jaccard)  weight 20%")
    print(f"    Message types received : {j['recv']*100:5.1f}%  (Jaccard)  weight 20%")
    print(f"    Service types          : {j['service_types']*100:5.1f}%  (Jaccard)  weight 20%")
    print(f"    FSM states             : {j['states']*100:5.1f}%  (Jaccard)  weight 20%")
    print(f"    Network level          : {r['network']['score']:5.1f}%  (binary)   weight 20%")
    print(f"    {'─'*45}")
    print(f"    Composite score        : {r['composite_score']:5.1f}%")

    # Network detail
    net = r["network"]
    print(f"\n  NETWORK LEVEL")
    print(f"    Protocol SCTP (132) : {'✓' if net['has_protocol'] else '✗'}")
    print(f"    Port number         : {'✓' if net['has_port'] else '✗'}")

    # Messages sent
    print(f"\n  MESSAGES SENT (from-device)  J={j['sent']:.3f}")
    print(f"    ✓ Present : {fmt(r['sent']['present'])}")
    print(f"    ✗ Missing : {fmt(r['sent']['missing'])}")
    if r["sent"]["extra"]:
        print(f"    ⚠ Extra   : {r['sent']['extra']}  ← not in ground truth")
    else:
        print(f"    ⚠ Extra   : —")

    # Messages received
    print(f"\n  MESSAGES RECEIVED (to-device)  J={j['recv']:.3f}")
    print(f"    ✓ Present : {fmt(r['recv']['present'])}")
    print(f"    ✗ Missing : {fmt(r['recv']['missing'])}")
    if r["recv"]["extra"]:
        print(f"    ⚠ Extra   : {r['recv']['extra']}  ← not in ground truth")
    else:
        print(f"    ⚠ Extra   : —")

    # Service types
    print(f"\n  SERVICE TYPES  J={j['service_types']:.3f}")
    print(f"    ✓ Present : {fmt(r['svc']['present'])}")
    print(f"    ✗ Missing : {fmt(r['svc']['missing'])}")
    if r["svc"]["extra"]:
        print(f"    ⚠ Extra   : {r['svc']['extra']}  ← not in ground truth")
    else:
        print(f"    ⚠ Extra   : —")

    # FSM states
    print(f"\n  FSM STATES  J={j['states']:.3f}")
    print(f"    ✓ Present : {fmt(r['states']['present'])}")
    print(f"    ✗ Missing : {fmt(r['states']['missing'])}")
    if r["states"]["extra"]:
        print(f"    ⚠ Extra   : {r['states']['extra']}  ← not in ground truth")
    else:
        print(f"    ⚠ Extra   : —")

    if r["notes"]:
        print(f"\n  NOTES")
        for n in r["notes"]:
            print(f"    → {n}")
    print()


# main

if __name__ == "__main__":
    args = sys.argv[1:]

    if "--list-components" in args:
        print("\nAvailable components and interfaces:")
        for comp, interfaces in GROUND_TRUTH.items():
            ifaces = [i for i, v in interfaces.items() if v is not None]
            print(f"  {comp}: {', '.join(ifaces)}")
        sys.exit(0)

    run_all = "--single" not in args
    args = [a for a in args if a not in ("--all", "--single")]

    component = DEFAULT_COMPONENT
    interface = DEFAULT_INTERFACE
    files = []

    i = 0
    while i < len(args):
        if args[i] == "--component" and i + 1 < len(args):
            component = args[i + 1]; i += 2
        elif args[i] == "--interface" and i + 1 < len(args):
            interface = args[i + 1]; i += 2
        else:
            files.append(args[i]); i += 1

    if not files:
        print("Usage: python3 mud_compare_v2.py [--all] [--component NAME] "
              "[--interface NAME] profile1.json ...", file=sys.stderr)
        sys.exit(1)

    # carico i profili e vedo di che tipo sono

    profiles = []
    for path in files:
        try:
            with open(path) as f:
                profile = json.load(f)
            ptype = detect_profile_type(profile)
            profiles.append((path, profile, ptype))
        except FileNotFoundError:
            print(f"Error: file '{path}' not found.", file=sys.stderr)
            sys.exit(1)
        except json.JSONDecodeError as e:
            print(f"Error: invalid JSON in '{path}': {e}", file=sys.stderr)
            sys.exit(1)

    sep2 = "=" * 66

    if run_all:
        # provo tutte le combinazioni componente/interfaccia del ground truth
        all_reports = []
        for comp, interfaces in GROUND_TRUTH.items():
            for iface, gt_entry in interfaces.items():
                if gt_entry is None:
                    continue
                print(f"\n{sep2}")
                print(f"  {comp} / {iface}")
                print(f"{sep2}")
                print(f"  sent     : {gt_entry['sent']}")
                print(f"  received : {gt_entry['received']}")
                print(f"  services : {gt_entry.get('service_types', [])}")
                print(f"  states   : {gt_entry.get('states', [])}")
                for path, profile, ptype in profiles:
                    if ptype == "fsm":
                        messages = extract_fsm_mud_messages(profile, filter_component=comp, filter_interface=iface)
                    else:
                        messages = extract_mudgee_messages(profile)
                    r = evaluate(messages, path, comp, iface)
                    if r:
                        all_reports.append(r)
                        print_report(r)

        # tabella riassuntiva con tutte le combinazioni
        if all_reports:
            print(f"\n{sep2}")
            print(f"  GLOBAL SUMMARY")
            print(f"{sep2}")
            hdr = (f"  {'Comp/Iface':<22} {'Profile':<28} "
                   f"{'J-sent':>7} {'J-recv':>7} {'J-svc':>7} "
                   f"{'J-states':>9} {'Net':>5} {'Composite':>10}")
            print(hdr)
            print(f"  {'─'*22} {'─'*28} {'─'*7} {'─'*7} {'─'*7} {'─'*9} {'─'*5} {'─'*10}")
            for r in all_reports:
                j = r["jaccard"]
                ci = f"{r['component']} / {r['interface']}"
                pname = r['profile_name'][-28:] if len(r['profile_name']) > 28 else r['profile_name']
                print(f"  {ci:<22} {pname:<28} "
                      f"{j['sent']:>6.3f}  {j['recv']:>6.3f}  "
                      f"{j['service_types']:>6.3f}  {j['states']:>8.3f}  "
                      f"{r['network']['score']:>4.0f}%  "
                      f"{r['composite_score']:>9.1f}%")

            # media dei punteggi per ogni profilo
            from collections import defaultdict
            profile_scores = defaultdict(list)
            profile_details = defaultdict(lambda: {"j_sent": [], "j_recv": [], "j_svc": [], "j_states": [], "net": []})
            for r in all_reports:
                p = r['profile_name']
                j = r["jaccard"]
                profile_scores[p].append(r['composite_score'])
                profile_details[p]["j_sent"].append(j['sent'])
                profile_details[p]["j_recv"].append(j['recv'])
                profile_details[p]["j_svc"].append(j['service_types'])
                profile_details[p]["j_states"].append(j['states'])
                profile_details[p]["net"].append(r['network']['score'])

            print(f"\n  {'─'*95}")
            print(f"  OVERALL SCORE  (average across all component/interface combinations)")
            print(f"  {'─'*95}")
            print(f"  {'Profile':<35} {'J-sent':>8} {'J-recv':>8} {'J-svc':>8} {'J-states':>10} {'Network':>9} {'Overall':>10}")
            print(f"  {'─'*35} {'─'*8} {'─'*8} {'─'*8} {'─'*10} {'─'*9} {'─'*10}")
            for p, scores in profile_scores.items():
                d = profile_details[p]
                avg_sent   = sum(d["j_sent"])   / len(d["j_sent"])
                avg_recv   = sum(d["j_recv"])   / len(d["j_recv"])
                avg_svc    = sum(d["j_svc"])    / len(d["j_svc"])
                avg_states = sum(d["j_states"]) / len(d["j_states"])
                avg_net    = sum(d["net"])       / len(d["net"])
                overall    = sum(scores)         / len(scores)
                pname = p[-35:] if len(p) > 35 else p
                print(f"  {pname:<35} "
                      f"{avg_sent:>7.3f}  {avg_recv:>7.3f}  "
                      f"{avg_svc:>7.3f}  {avg_states:>9.3f}  "
                      f"{avg_net:>8.1f}%  {overall:>9.1f}%")
            print()
        sys.exit(0)

    # modalita --single: solo il componente/interfaccia scelto
    if component not in GROUND_TRUTH:
        print(f"Error: unknown component '{component}'.", file=sys.stderr)
        sys.exit(1)

    gt_entry = GROUND_TRUTH[component].get(interface)
    print(f"\n{sep2}")
    print(f"  MUD PROFILE COMPLETENESS EVALUATION  (Jaccard similarity)")
    print(f"  Component : {component}  |  Interface : {interface}")
    print(f"{sep2}")

    if gt_entry is None:
        print(f"\n  {component} does not use the {interface} interface.")
        sys.exit(0)

    print(f"\n  GROUND TRUTH")
    print(f"    sent     : {gt_entry['sent']}")
    print(f"    received : {gt_entry['received']}")
    print(f"    services : {gt_entry.get('service_types', [])}")
    print(f"    states   : {gt_entry.get('states', [])}")

    reports = []
    for path, profile, ptype in profiles:
        if ptype == "fsm":
            messages = extract_fsm_mud_messages(profile)
        else:
            messages = extract_mudgee_messages(profile)
        r = evaluate(messages, path, component, interface)
        reports.append(r)
        print_report(r)

    valid = [r for r in reports if r is not None]
    if valid:
        print(f"{sep2}")
        print(f"  SUMMARY  --  {component} / {interface}")
        print(f"{sep2}")
        print(f"  {'Profile':<35} {'J-sent':>7} {'J-recv':>7} "
              f"{'J-svc':>7} {'J-states':>9} {'Network':>8} {'Composite':>10}")
        print(f"  {'─'*35} {'─'*7} {'─'*7} {'─'*7} {'─'*9} {'─'*8} {'─'*10}")
        for r in valid:
            j = r["jaccard"]
            print(f"  {r['profile_name']:<35} "
                  f"{j['sent']:>6.3f}  {j['recv']:>6.3f}  "
                  f"{j['service_types']:>6.3f}  {j['states']:>8.3f}  "
                  f"{r['network']['score']:>7.1f}%  "
                  f"{r['composite_score']:>9.1f}%")
        print()