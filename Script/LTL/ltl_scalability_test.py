#!/usr/bin/env python3
# misura quanto ci mette il model checker al crescere del numero di xApp
# in pratica simulo un deployment con tanti xApp e vedo se il framework regge
# uso: python3 ltl_scalability_test.py mud_near_rt_ric_extended.json
#      python3 ltl_scalability_test.py mud_near_rt_ric_extended.json --max-xapps 50

import json
import copy
import time
import argparse
import sys
import os

# aggiungo la cartella dello script al path cosi riesco a importare mud_model_checker
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mud_model_checker as checker


# fa un profilo mud con n_xapps copie di xApp KPM
# ogni xApp in piu si porta dietro la sua voce componente e la sua coppia di acl
def generate_xapp_profile(base_profile, n_xapps):
    p = copy.deepcopy(base_profile)

    # prendo la voce originale di xApp KPM/E2 da clonare
    components = p.get("oran-extension", {}).get("components", [])
    kpm_comp = next(
        (c for c in components
         if c.get("component") == "xApp KPM" and c.get("interface") == "E2"),
        None
    )
    if not kpm_comp:
        print("Warning: xApp KPM/E2 not found in base profile", file=sys.stderr)
        return p

    # prendo anche le acl originali di xApp KPM
    acls = p.get("ietf-access-control-list:access-lists", {}).get("acl", [])
    kpm_from = next(
        (a for a in acls if a["name"].lower() == "from-xapp-kpm-e2"), None)
    kpm_to = next(
        (a for a in acls if a["name"].lower() == "to-xapp-kpm-e2"), None)

    # aggiungo gli xApp dal 2 in poi (il primo c'e gia)
    for i in range(2, n_xapps + 1):
        name = f"xApp KPM {i}"
        comp_key = f"xapp-kpm-{i}"

        # copia della voce componente
        new_comp = copy.deepcopy(kpm_comp)
        new_comp["component"] = name
        components.append(new_comp)

        # copia della coppia di acl
        if kpm_from:
            new_from = copy.deepcopy(kpm_from)
            new_from["name"] = f"from-{comp_key}-e2"
            acls.append(new_from)
        if kpm_to:
            new_to = copy.deepcopy(kpm_to)
            new_to["name"] = f"to-{comp_key}-e2"
            acls.append(new_to)

    return p


# lancia il checker su un profilo tenuto in memoria e ritorna i secondi impiegati
def run_checker_on_profile(profile_dict):
    # lo scrivo su un file temporaneo perche il checker vuole un path
    tmp_path = "/tmp/ltl_scalability_test_tmp.json"
    with open(tmp_path, "w") as f:
        json.dump(profile_dict, f)

    start = time.perf_counter()

    # faccio girare il checker
    comp_states, comp_transitions = checker.parse_mud_profile(tmp_path)
    components_to_check = {
        k: v for k, v in comp_states.items()
    }

    all_kripke = {}
    for ck in comp_states:
        K = checker.build_kripke(ck, comp_states, comp_transitions)
        if K:
            all_kripke[ck] = K

    for comp_key, comp_info in components_to_check.items():
        comp = comp_info["component"]
        iface = comp_info["interface"]
        K = all_kripke.get(comp_key)
        if not K:
            continue

        companion_key = checker._comp_key(comp, "A1")
        K_companion = all_kripke.get(companion_key)

        for rule_id, rule in checker.LTL_RULES.items():
            if iface not in rule.get("interfaces", [iface]):
                continue
            checker.check_ltl_on_kripke(K, rule_id, rule, K_companion=K_companion)

    elapsed = time.perf_counter() - start
    return elapsed


# stampa i risultati in tabella
def print_results(results):
    sep = "=" * 55
    sep2 = "-" * 55

    print(f"\n{sep}")
    print(f"  LTL FRAMEWORK SCALABILITY TEST")
    print(f"{sep}")
    print(f"  {'xApps':>8}  {'Components':>12}  {'Rules checked':>14}  {'Time (s)':>10}")
    print(f"  {'─'*8}  {'─'*12}  {'─'*14}  {'─'*10}")

    for r in results:
        print(f"  {r['n_xapps']:>8}  {r['n_components']:>12}  "
              f"{r['n_rules']:>14}  {r['time_s']:>10.4f}")

    print(f"\n  {sep2}")

    # stima lineare veloce: tiro una retta tra primo e ultimo punto
    if len(results) >= 2:
        x1, y1 = results[0]["n_xapps"],  results[0]["time_s"]
        x2, y2 = results[-1]["n_xapps"], results[-1]["time_s"]
        if x2 != x1:
            slope = (y2 - y1) / (x2 - x1)
            print(f"  Estimated time per additional xApp: {slope*1000:.2f} ms")
            for target in [50, 100]:
                est = y1 + slope * (target - x1)
                print(f"  Estimated time for {target} xApps: {est:.3f} s")

    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Measure LTL model checker execution time vs number of xApps")
    parser.add_argument("profile", help="Base MUD profile JSON")
    parser.add_argument("--max-xapps", type=int, default=20,
                        help="Maximum number of xApps to test (default: 20)")
    parser.add_argument("--step", type=int, default=2,
                        help="Step size for xApp count (default: 2)")
    parser.add_argument("--repeats", type=int, default=3,
                        help="Number of repetitions per measurement (default: 3)")
    args = parser.parse_args()

    print(f"Loading base profile: {args.profile}")
    with open(args.profile) as f:
        base = json.load(f)

    # costruisco la lista dei numeri di xApp da provare: 1, poi step, 2*step, ...
    xapp_counts = [1]
    n = args.step
    while n <= args.max_xapps:
        xapp_counts.append(n)
        n += args.step

    print(f"Testing with xApp counts: {xapp_counts}")
    print(f"Repeating each measurement {args.repeats} times\n")

    results = []
    for n_xapps in xapp_counts:
        profile = generate_xapp_profile(base, n_xapps)

        # conto componenti e regole
        n_components = len(profile.get("oran-extension", {}).get("components", []))
        n_rules = len(checker.LTL_RULES) * n_components

        # misuro il tempo, media su piu ripetizioni
        times = []
        for _ in range(args.repeats):
            t = run_checker_on_profile(profile)
            times.append(t)
        avg_time = sum(times) / len(times)

        print(f"  xApps={n_xapps:3d}  components={n_components:3d}  "
              f"time={avg_time:.4f}s  (min={min(times):.4f}  max={max(times):.4f})")

        results.append({
            "n_xapps":     n_xapps,
            "n_components": n_components,
            "n_rules":     n_rules,
            "time_s":      avg_time,
            "time_min":    min(times),
            "time_max":    max(times),
        })

    print_results(results)

    # salvo i risultati in json
    out_path = "scalability_results.json"
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"Results saved to {out_path}")

# Test 2: cambio il numero di regole, tengo fissi 10 xApp
print("\nTest 2: varying number of rules (fixed 10 xApps)")
profile_10 = generate_xapp_profile(base, 10)

# provo via via sottoinsiemi di regole sempre piu grandi
all_rule_ids = list(checker.LTL_RULES.keys())
rule_subsets = [all_rule_ids[:n] for n in range(2, len(all_rule_ids)+1, 2)]

rules_results = []
for subset in rule_subsets:
    times = []
    for _ in range(args.repeats):
        tmp_path = "/tmp/ltl_scalability_rules_tmp.json"
        with open(tmp_path, "w") as f:
            json.dump(profile_10, f)

        start = time.perf_counter()
        comp_states, comp_transitions = checker.parse_mud_profile(tmp_path)
        all_kripke = {}
        for ck in comp_states:
            K = checker.build_kripke(ck, comp_states, comp_transitions)
            if K:
                all_kripke[ck] = K
        for comp_key, comp_info in comp_states.items():
            comp = comp_info["component"]
            iface = comp_info["interface"]
            K = all_kripke.get(comp_key)
            if not K:
                continue
            companion_key = checker._comp_key(comp, "A1")
            K_companion = all_kripke.get(companion_key)
            for rule_id in subset:
                rule = checker.LTL_RULES.get(rule_id)
                if not rule:
                    continue
                if iface not in rule.get("interfaces", [iface]):
                    continue
                checker.check_ltl_on_kripke(K, rule_id, rule, K_companion=K_companion)
        elapsed = time.perf_counter() - start
        times.append(elapsed)

    avg = sum(times) / len(times)
    print(f"  rules={len(subset):3d}  time={avg:.4f}s  (min={min(times):.4f}  max={max(times):.4f})")
    rules_results.append({"n_rules": len(subset), "time_s": avg})