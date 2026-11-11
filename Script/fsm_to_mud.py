#!/usr/bin/env python3

# prende uno o piu file json con le fsm oran e li trasforma in un unico profilo mud
# (formato rfc 8520 + estensione oran)
# direction "sent" -> va nella from-device, "received" -> nella to-device, "sent or received" -> tutte e due
# uso: python3 fsm_to_mud.py fsm1.json fsm2.json ... > mud_profile.json

import json
import sys
from datetime import datetime, timezone
from collections import defaultdict

# legge una fsm e divide le transizioni tra messaggi inviati e ricevuti ritorna componente, interfaccia, dict inviati, dict ricevuti
def process_fsm(fsm: dict) -> tuple:
    component  = fsm.get("component", "unknown")
    interface  = fsm.get("interface", "E2")
    transitions = fsm.get("transitions", [])

    from_device = defaultdict(list)
    to_device   = defaultdict(list)

    for t in transitions:
        trigger   = t.get("e2ap-message-type") or t.get("trigger", "")
        direction = t.get("direction", "").lower().strip()
        condition = t.get("condition", "")
        from_state = t.get("from", "")
        to_state   = t.get("to", "")

        entry = {
            "from": from_state,
            "to":   to_state,
            "condition": condition
        }
        # se c'e sia sent che received finisce in entrambi
        if "sent" in direction:
            from_device[trigger].append(entry)
        if "received" in direction:
            to_device[trigger].append(entry)

    return component, interface, dict(from_device), dict(to_device)

# crea una acl con una regola (ace) per ogni tipo di messaggio
def build_acl(acl_name: str, messages: dict, port: int = None) -> dict:
    aces = []
    for msg_type, transitions in messages.items():
        ace = {
            "name": msg_type.lower().replace(" ", "-").replace("(", "").replace(")", ""),
            "matches": {
                "ipv4": {"protocol": 132},
                "oran-extension": {
                    "ran-function-short-name": "ORAN-E2SM-KPM",
                    "ran-function-id": "dynamic",
                    "authorized-message-types": [msg_type],
                    "transitions": transitions
                }
            },
            "actions": {"forwarding": "accept"}
        }
        # la porta la metto solo se c'e
        if port:
            ace["matches"]["sctp"] = {
                "destination-port": {"operator": "eq", "port": port}
            }
        aces.append(ace)
    return {
        "name": acl_name,
        "type": "ipv4-acl-type",
        "aces": {"ace": aces}
    }

# mette insieme tutte le fsm in un solo profilo mud per ogni fsm escono 2 acl: from-componente-interfaccia e to-componente-interfaccia
def fsms_to_mud(fsm_list: list) -> dict:
    all_acls       = []
    from_policy    = []
    to_policy      = []
    all_components = []

    for fsm in fsm_list:
        component, interface, from_dev, to_dev = process_fsm(fsm)
        states = fsm.get("states", [])
        comp_key = f"{component.lower().replace(' ', '-').replace('/', '-')}-{interface.lower()}"

        all_components.append({
            "component": component,
            "interface": interface,
            "states":    states
        })

        if from_dev:
            from_acl_name = f"from-{comp_key}"
            all_acls.append(build_acl(from_acl_name, from_dev))
            from_policy.append({"name": from_acl_name})

        if to_dev:
            to_acl_name = f"to-{comp_key}"
            all_acls.append(build_acl(to_acl_name, to_dev))
            to_policy.append({"name": to_acl_name})

    mud = {
        "ietf-mud:mud": {
            "mud-version": 1,
            "mud-url": "urn:oran:ecosystem:all-components",
            "last-update": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "cache-validity": 1440,
            "is-supported": True,
            "systeminfo": "O-RAN ecosystem MUD profile — all components and interfaces",
            "from-device-policy": {
                "access-lists": {"access-list": from_policy}
            },
            "to-device-policy": {
                "access-lists": {"access-list": to_policy}
            }
        },
        "ietf-access-control-list:access-lists": {
            "acl": all_acls
        },
        "oran-extension": {
            "components": all_components,
            "prohibited-message-types": ["RIC CONTROL REQUEST from non-authorized xApp"],
            "notes": [
                "Each ACL corresponds to one component/interface combination.",
                "ACL names follow the pattern: from-{component}-{interface} and to-{component}-{interface}.",
                "direction 'sent or received' generates rules in both policies."
            ]
        }
    }

    return mud


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 fsm_to_mud.py fsm1.json [fsm2.json ...]",
              file=sys.stderr)
        sys.exit(1)

    fsm_list = []
    for path in sys.argv[1:]:
        try:
            with open(path) as f:
                fsm = json.load(f)
            # il file puo avere una fsm sola o una lista di fsm
            if isinstance(fsm, list):
                fsm_list.extend(fsm)
            else:
                fsm_list.append(fsm)
            print(f"  Loaded: {path} ({fsm.get('component','?')} / {fsm.get('interface','?')})",
                  file=sys.stderr)
        except FileNotFoundError:
            print(f"Error: file '{path}' not found.", file=sys.stderr)
            sys.exit(1)
        except json.JSONDecodeError as e:
            print(f"Error: invalid JSON in '{path}': {e}", file=sys.stderr)
            sys.exit(1)

    mud = fsms_to_mud(fsm_list)
    print(json.dumps(mud, indent=2))