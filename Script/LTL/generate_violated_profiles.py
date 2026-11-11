#!/usr/bin/env python3
# prende un profilo mud giusto e ne sforna delle versioni "rotte" apposta, con una violazione ciascuna
# serve per controllare che il model checker le becchi davvero
# le violazioni:
#   V1: xApp KPM con transizione SUBSCRIBED -> SUBSCRIPTION_PENDING (rompe E9)
#   V2: Near-RT RIC che accetta E2 SETUP REQUEST dopo OPERATIONAL (rompe E10)
#   V3: xApp KPM autorizzato a mandare RIC CONTROL REQUEST (rompe E6)
#   V4: RIC SUBSCRIPTION REQUEST che non porta a niente, non arriva mai a SUBSCRIBED (rompe E2)
# uso: python3 generate_violated_profiles.py mud_near_rt_ric_extended.json
#      python3 generate_violated_profiles.py mud_near_rt_ric_extended.json --output-dir ./violated/

import json
import copy
import argparse
import os
import sys


def load_profile(path):
    with open(path) as f:
        return json.load(f)


def save_profile(profile, path):
    with open(path, "w") as f:
        json.dump(profile, f, indent=2)
    print(f"  Saved: {path}")


# cerca dentro una acl la regola (ace) che ha un certo tipo di messaggio
def find_ace(profile, acl_name, msg_type):
    acls = profile.get("ietf-access-control-list:access-lists", {}).get("acl", [])
    for acl in acls:
        if acl["name"].lower() == acl_name.lower():
            for ace in acl.get("aces", {}).get("ace", []):
                msgs = ace.get("matches", {}).get("oran-extension", {}) \
                          .get("authorized-message-types", [])
                if msg_type in msgs:
                    return ace
    return None


# cerca la voce di un componente dentro oran-extension.components
def find_component(profile, component, interface):
    for c in profile.get("oran-extension", {}).get("components", []):
        if c.get("component") == component and c.get("interface") == interface:
            return c
    return None


# V1: flooding di subscription
# aggiungo a xApp KPM/E2 la transizione SUBSCRIBED -> SUBSCRIPTION_PENDING
# cosi si puo ri-sottoscrivere senza passare dal DELETE, che e proprio quello che E9 vieta
def make_v1_subscription_flooding(profile):
    p = copy.deepcopy(profile)

    acls = p.get("ietf-access-control-list:access-lists", {}).get("acl", [])
    for acl in acls:
        if acl["name"].lower() == "from-xapp-kpm-e2":
            for ace in acl.get("aces", {}).get("ace", []):
                msgs = ace.get("matches", {}).get("oran-extension", {}) \
                          .get("authorized-message-types", [])
                if "RIC SUBSCRIPTION REQUEST" in msgs:
                    transitions = ace["matches"]["oran-extension"].get("transitions", [])
                    # ecco la transizione incriminata
                    transitions.append({
                        "from": "SUBSCRIBED",
                        "to": "SUBSCRIPTION_PENDING",
                        "note": "INTENTIONAL VIOLATION: allows re-subscription without DELETE"
                    })
                    ace["matches"]["oran-extension"]["transitions"] = transitions
                    break

    p["oran-extension"]["violation"] = "V1: SUBSCRIBED->SUBSCRIPTION_PENDING added to xApp KPM/E2"
    return p


# V2: flooding di setup
# aggiungo a Near-RT RIC/E2 la transizione OPERATIONAL -> SCTP_ESTABLISHED
# cosi dopo il setup si puo tornare indietro e rifare un E2 SETUP REQUEST (rompe E10)
def make_v2_setup_flooding(profile):
    p = copy.deepcopy(profile)

    acls = p.get("ietf-access-control-list:access-lists", {}).get("acl", [])
    for acl in acls:
        if acl["name"].lower() == "to-near-rt-ric-e2":
            for ace in acl.get("aces", {}).get("ace", []):
                msgs = ace.get("matches", {}).get("oran-extension", {}) \
                          .get("authorized-message-types", [])
                if "E2 SETUP REQUEST" in msgs:
                    transitions = ace["matches"]["oran-extension"].get("transitions", [])
                    # transizione incriminata
                    transitions.append({
                        "from": "OPERATIONAL",
                        "to": "SCTP_ESTABLISHED",
                        "note": "INTENTIONAL VIOLATION: allows E2 SETUP after OPERATIONAL"
                    })
                    ace["matches"]["oran-extension"]["transitions"] = transitions
                    break

    p["oran-extension"]["violation"] = "V2: OPERATIONAL->SCTP_ESTABLISHED added to Near-RT RIC/E2"
    return p


# V3: xApp KPM che manda CONTROL REQUEST
# aggiungo una regola che autorizza RIC CONTROL REQUEST per xApp KPM/E2
# ma il KPM fa solo REPORT, il CONTROL non e roba sua (rompe E6)
def make_v3_kpm_control_request(profile):
    p = copy.deepcopy(profile)

    acls = p.get("ietf-access-control-list:access-lists", {}).get("acl", [])
    for acl in acls:
        if acl["name"].lower() == "from-xapp-kpm-e2":
            # nuova regola fasulla
            new_ace = {
                "name": "kpm-control-request-violation",
                "matches": {
                    "oran-extension": {
                        "authorized-message-types": ["RIC CONTROL REQUEST"],
                        "transitions": [
                            {
                                "from": "SUBSCRIBED",
                                "to": "SUBSCRIBED",
                                "note": "INTENTIONAL VIOLATION: KPM should not send CONTROL REQUEST"
                            }
                        ]
                    }
                },
                "actions": {"forwarding": "accept"}
            }
            acl["aces"]["ace"].append(new_ace)
            break

    p["oran-extension"]["violation"] = "V3: RIC CONTROL REQUEST added to xApp KPM/E2 authorized messages"
    return p


# V4: subscription che non va da nessuna parte
# tolgo da xApp KPM/E2 la transizione SUBSCRIPTION_PENDING -> SUBSCRIBED
# senza quella la subscription non arriva mai a SUBSCRIBED e nessuna INDICATION puo partire (rompe E2)
def make_v4_no_subscription_response(profile):
    p = copy.deepcopy(profile)

    acls = p.get("ietf-access-control-list:access-lists", {}).get("acl", [])
    for acl in acls:
        if acl["name"].lower() == "to-xapp-kpm-e2":
            for ace in acl.get("aces", {}).get("ace", []):
                msgs = ace.get("matches", {}).get("oran-extension", {}) \
                          .get("authorized-message-types", [])
                if "RIC SUBSCRIPTION RESPONSE" in msgs:
                    transitions = ace["matches"]["oran-extension"].get("transitions", [])
                    # butto via la transizione buona
                    original_len = len(transitions)
                    transitions = [
                        t for t in transitions
                        if not (t.get("from") == "SUBSCRIPTION_PENDING"
                                and t.get("to") == "SUBSCRIBED")
                    ]
                    ace["matches"]["oran-extension"]["transitions"] = transitions
                    removed = original_len - len(transitions)
                    if removed == 0:
                        # non c'era esplicita: ne metto una sbagliata al suo posto
                        transitions.append({
                            "from": "SUBSCRIPTION_PENDING",
                            "to": "IDLE",
                            "note": "INTENTIONAL VIOLATION: subscription never reaches SUBSCRIBED"
                        })
                        ace["matches"]["oran-extension"]["transitions"] = transitions
                    break

    p["oran-extension"]["violation"] = "V4: SUBSCRIPTION_PENDING->SUBSCRIBED removed from xApp KPM/E2"
    return p


# elenco delle violazioni: nome -> (funzione che la crea, descrizione)
VIOLATIONS = {
    "v1_subscription_flooding": (
        make_v1_subscription_flooding,
        "E9: xApp KPM has SUBSCRIBED->SUBSCRIPTION_PENDING (allows re-subscription without DELETE)"
    ),
    "v2_setup_flooding": (
        make_v2_setup_flooding,
        "E10: Near-RT RIC has OPERATIONAL->SCTP_ESTABLISHED (allows E2 SETUP after completion)"
    ),
    "v3_kpm_control_request": (
        make_v3_kpm_control_request,
        "E6: xApp KPM is authorized to send RIC CONTROL REQUEST"
    ),
    "v4_no_subscription_response": (
        make_v4_no_subscription_response,
        "E2: xApp KPM SUBSCRIPTION_PENDING cannot reach SUBSCRIBED (no path to INDICATION)"
    ),
}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Generate MUD profiles with intentional LTL violations")
    parser.add_argument("profile", help="Base MUD profile JSON")
    parser.add_argument("--output-dir", default=".",
                        help="Output directory (default: current)")
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    print(f"Loading base profile: {args.profile}")
    base = load_profile(args.profile)

    print(f"\nGenerating {len(VIOLATIONS)} violated profiles:\n")
    for name, (generator, description) in VIOLATIONS.items():
        print(f"  {name}")
        print(f"  Violation: {description}")
        violated = generator(base)
        out_path = os.path.join(args.output_dir, f"mud_{name}.json")
        save_profile(violated, out_path)
        print()

    print("Done.")
    # ricordo come lanciare il checker su ogni profilo rotto
    print(f"\nRun the model checker on each violated profile:")
    for name in VIOLATIONS:
        print(f"  python3 mud_model_checker.py {args.output_dir}/mud_{name}.json")