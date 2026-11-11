#!/usr/bin/env python3
# aggiunge dei campi extra ai componenti dentro oran-extension, per le regole E7, AU1, AU2:
#   - ran-function-id: l'id della ran function di ogni xApp (E7)
#   - requires-authorization: se il componente ha bisogno dell'ok da A1/SMO (AU1)
#   - policy-scope: se le policy A1 sono per-slice (AU2)
# uso: python3 mud_add_metadata.py mudgee_fsm_mud_merge.json > mud_extended.json
#      python3 mud_add_metadata.py mud_near_rt_ric.json > mud_near_rt_ric_extended.json

import json
import sys


# metadati da aggiungere, divisi per (componente, interfaccia)
METADATA = {
    # E7 - gli id delle ran function (dalle specifiche O-RAN.WG3.E2SM)
    # KPM usa l'id 2, RC usa l'id 3
    ("xApp KPM", "E2"): {
        "ran-function-id": 2,
        "ran-function-name": "ORAN-E2SM-KPM",
        "requires-authorization": True,
        "authorization-source": "A1",
    },
    ("xApp RC", "E2"): {
        "ran-function-id": 3,
        "ran-function-name": "ORAN-E2SM-RC",
        "requires-authorization": True,
        "authorization-source": "A1",
    },
    # AU1 - gli xApp su E2 hanno bisogno dell'autorizzazione
    ("xApp KPM", "A1"): {
        "requires-authorization": True,
        "authorization-source": "SMO",
    },
    ("xApp RC", "A1"): {
        "requires-authorization": True,
        "authorization-source": "SMO",
    },
    # AU2 - policy per-slice sulle interfacce A1
    ("Near-RT RIC", "A1"): {
        "policy-scope": {
            "slice-aware": True,
            "slice-id-field": "s-nssai",
            "description": "A1 policies are applied per-slice using S-NSSAI identifier"
        }
    },
    ("Non-RT RIC", "A1"): {
        "policy-scope": {
            "slice-aware": True,
            "slice-id-field": "s-nssai",
            "description": "A1 policies are scoped per-slice using S-NSSAI identifier"
        }
    },
}


# scorre i componenti e aggiunge i campi mancanti (non sovrascrive quelli gia presenti)
def add_metadata(profile):
    oran = profile.get("oran-extension", {})
    components = oran.get("components", [])

    updated = 0
    for comp_entry in components:
        comp = comp_entry.get("component")
        iface = comp_entry.get("interface")
        key = (comp, iface)

        if key in METADATA:
            for field, value in METADATA[key].items():
                if field not in comp_entry:
                    comp_entry[field] = value
                    updated += 1
            print(f"  Updated: {comp} / {iface}", file=sys.stderr)

    print(f"  Total fields added: {updated}", file=sys.stderr)
    return profile


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 mud_add_metadata.py <mud_profile.json>",
              file=sys.stderr)
        sys.exit(1)

    input_path = sys.argv[1]
    print(f"Loading: {input_path}", file=sys.stderr)

    with open(input_path) as f:
        profile = json.load(f)

    print("Adding metadata...", file=sys.stderr)
    updated_profile = add_metadata(profile)

    print(json.dumps(updated_profile, indent=2))
    print("Done.", file=sys.stderr)