#!/usr/bin/env python3
# spezza il profilo mud unico in 3 profili, uno per controller:
#   - mud_near_rt_ric.json  (Near-RT RIC: interfacce E2 + A1)
#   - mud_smo.json          (SMO: interfaccia O1)
#   - mud_non_rt_ric.json   (Non-RT RIC: interfaccia A1)
# uso: python3 mud_split.py mudgee_fsm_mud_merge.json

import json
import sys
from datetime import datetime, timezone


# per ogni controller: che componenti/interfacce gli spettano + un po' di info per l'intestazione
CONTROLLERS = {
    "near_rt_ric": {
        "systeminfo": "O-RAN MUD profile — Near-RT RIC controller (E2 + A1 interfaces)",
        "mud_url": "urn:oran:near-rt-ric:mud-profile",
        "components": [
            ("Near-RT RIC", "E2"),
            ("Near-RT RIC", "A1"),
            ("xApp KPM",    "E2"),
            ("xApp RC",     "E2"),
            ("xApp KPM",    "A1"),
            ("xApp RC",     "A1"),
        ]
    },
    "smo": {
        "systeminfo": "O-RAN MUD profile — SMO controller (O1 interface)",
        "mud_url": "urn:oran:smo:mud-profile",
        "components": [
            ("SMO",         "O1"),
            ("O-DU",        "O1"),
            ("O-CU-CP",     "O1"),
            ("O-CU-UP",     "O1"),
            ("Near-RT RIC", "O1"),
        ]
    },
    "non_rt_ric": {
        "systeminfo": "O-RAN MUD profile — Non-RT RIC controller (A1 interface)",
        "mud_url": "urn:oran:non-rt-ric:mud-profile",
        "components": [
            ("Non-RT RIC", "A1"),
        ]
    },
}


# costruisce la chiave dell'acl da componente e interfaccia
def comp_key(component, interface):
    return (component.lower()
            .replace(" ", "-")
            .replace("/", "-")
            + "-" + interface.lower())


# tira fuori dal profilo sorgente le acl e i componenti di un controller
def build_controller_profile(source, controller_name, controller_def):

    target_pairs = {
        (comp, iface) for comp, iface in controller_def["components"]
    }
    target_keys = {comp_key(c, i) for c, i in target_pairs}

    # prendo le acl che corrispondono
    source_acls = (source.get("ietf-access-control-list:access-lists") or {})
    all_acls = source_acls.get("acl") or []

    matching_acls = []
    from_policy = []
    to_policy = []

    for acl in all_acls:
        name = acl.get("name", "")
        name_lower = name.lower()

        matched = False
        for key in target_keys:
            if name_lower == f"from-{key}" or name_lower == f"to-{key}":
                matched = True
                break

        if matched:
            matching_acls.append(acl)
            if name_lower.startswith("from-"):
                from_policy.append({"name": name})
            elif name_lower.startswith("to-"):
                to_policy.append({"name": name})

    # prendo le voci componente che corrispondono
    source_oran = source.get("oran-extension", {})
    all_components = source_oran.get("components", [])

    matching_components = [
        c for c in all_components
        if (c.get("component"), c.get("interface")) in target_pairs
    ]

    # metto insieme il profilo del controller
    profile = {
        "ietf-mud:mud": {
            "mud-version": 1,
            "mud-url": controller_def["mud_url"],
            "last-update": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "cache-validity": 1440,
            "is-supported": True,
            "systeminfo": controller_def["systeminfo"],
            "from-device-policy": {
                "access-lists": {"access-list": from_policy}
            },
            "to-device-policy": {
                "access-lists": {"access-list": to_policy}
            }
        },
        "ietf-access-control-list:access-lists": {
            "acl": matching_acls
        },
        "oran-extension": {
            "components": matching_components,
            "controller": controller_name,
            "notes": [
                f"Controller: {controller_name}",
                f"Interfaces covered: {sorted(set(i for _, i in target_pairs))}",
                f"Components covered: {sorted(set(c for c, _ in target_pairs))}",
            ]
        }
    }

    return profile


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 mud_split.py <unified_mud_profile.json>",
              file=sys.stderr)
        sys.exit(1)

    input_path = sys.argv[1]

    print(f"Loading: {input_path}", file=sys.stderr)
    with open(input_path) as f:
        source = json.load(f)

    total_acls = len(
        (source.get("ietf-access-control-list:access-lists") or {}).get("acl") or []
    )
    total_comps = len(
        (source.get("oran-extension") or {}).get("components") or []
    )
    print(f"Source: {total_acls} ACLs, {total_comps} components", file=sys.stderr)

    # per ogni controller costruisco e salvo il suo profilo
    for controller_name, controller_def in CONTROLLERS.items():
        profile = build_controller_profile(source, controller_name, controller_def)

        n_acls = len(profile["ietf-access-control-list:access-lists"]["acl"])
        n_comps = len(profile["oran-extension"]["components"])

        output_path = f"mud_{controller_name}.json"
        with open(output_path, "w") as f:
            json.dump(profile, f, indent=2)

        print(f"  ✓ {output_path} — {n_acls} ACLs, {n_comps} components",
              file=sys.stderr)

    print("Done.", file=sys.stderr)