#!/usr/bin/env python3

# prende un pcap vero con traffico e2ap e ne ricava dei pcap "finti" con degli attacchi dentro
# (serve per provare il validatore mud: traffico normale + flooding + replay)
# uso: python3 generate_attack_pcap.py --base-pcap ~/oai_e2ap_traffic.pcap
#      python3 generate_attack_pcap.py --base-pcap ~/oai_e2ap_traffic.pcap --flood-count 20

import argparse
import os
import copy
import subprocess
import json
from scapy.all import rdpcap, wrpcap, SCTP

E2AP_MSG_MAP = {
    "e2setuprequest":               "E2 SETUP REQUEST",
    "e2setupresponse":              "E2 SETUP RESPONSE",
    "ricsubscriptionrequest":       "RIC SUBSCRIPTION REQUEST",
    "ricsubscriptionresponse":      "RIC SUBSCRIPTION RESPONSE",
    "ricsubscriptiondeleterequest": "RIC SUBSCRIPTION DELETE REQUEST",
    "ricsubscriptiondeleteresponse":"RIC SUBSCRIPTION DELETE RESPONSE",
    "ricindication":                "RIC INDICATION",
    "riccontrolrequest":            "RIC CONTROL REQUEST",
    "resetrequest":                 "RESET REQUEST",
    "resetresponse":                "RESET RESPONSE",
    "e2removerequest":              "E2 REMOVAL REQUEST",
    "e2removeresponse":             "E2 REMOVAL RESPONSE",
}

# uso tshark per trovare quali frame sono e2ap e che tipo di messaggio sono ritorna la lista (numero_frame, tipo_messaggio) e l'insieme dei frame e2ap
def get_e2ap_info(pcap_path, e2ap_port=36421):
    # prendo solo i numeri dei frame e2ap
    cmd3 = [
        "tshark", "-r", pcap_path,
        "-d", f"sctp.port=={e2ap_port},e2ap",
        "-Y", "e2ap",
        "-T", "fields",
        "-e", "frame.number",
    ]
    result3 = subprocess.run(cmd3, capture_output=True, text=True)
    e2ap_frames = set()
    for line in result3.stdout.strip().split("\n"):
        if line.strip().isdigit():
            e2ap_frames.add(int(line.strip()))

    #  per ogni frame guardo l'output dettagliato per capire che messaggio e
    frame_to_msg = {}
    for fn in sorted(e2ap_frames):
        cmd = [
            "tshark", "-r", pcap_path,
            "-d", f"sctp.port=={e2ap_port},e2ap",
            "-Y", f"frame.number=={fn}",
            "-V",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)

        msg_type = None
        # il nome del messaggio compare subito dopo la riga procedureCode
        lines = result.stdout.split("\n")
        for i, line in enumerate(lines):
            stripped = line.strip()
            stripped_lower = stripped.lower().replace(" ", "").replace("-", "")
            # controllo come inizia la riga per capire il tipo
            if stripped.startswith("E2setupRequest"):
                msg_type = "E2 SETUP REQUEST"
                break
            elif stripped.startswith("E2setupResponse"):
                msg_type = "E2 SETUP RESPONSE"
                break
            elif stripped.startswith("RICsubscriptionRequest"):
                msg_type = "RIC SUBSCRIPTION REQUEST"
                break
            elif stripped.startswith("RICsubscriptionResponse"):
                msg_type = "RIC SUBSCRIPTION RESPONSE"
                break
            elif stripped.startswith("RICsubscriptionDeleteRequest"):
                msg_type = "RIC SUBSCRIPTION DELETE REQUEST"
                break
            elif stripped.startswith("RICsubscriptionDeleteResponse"):
                msg_type = "RIC SUBSCRIPTION DELETE RESPONSE"
                break
            elif stripped.startswith("RICindication"):
                msg_type = "RIC INDICATION"
                break
            elif stripped.startswith("RICcontrolRequest"):
                msg_type = "RIC CONTROL REQUEST"
                break
            elif stripped.startswith("ResetRequest"):
                msg_type = "RESET REQUEST"
                break
            elif stripped.startswith("ResetResponse"):
                msg_type = "RESET RESPONSE"
                break
            elif stripped.startswith("E2RemovalRequest"):
                msg_type = "E2 REMOVAL REQUEST"
                break
            elif stripped.startswith("E2RemovalResponse"):
                msg_type = "E2 REMOVAL RESPONSE"
                break

        frame_to_msg[fn] = msg_type or "UNKNOWN"

    frame_info = [(fn, frame_to_msg[fn]) for fn in sorted(e2ap_frames)]
    return frame_info, e2ap_frames

# carico i pacchetti e2ap: tshark mi dice quali sono e che tipo, scapy mi da i byte veri e ritorna la lista (tipo_messaggio, pacchetto_scapy)
def load_e2ap_packets(pcap_path, e2ap_port=36421):
    frame_info, e2ap_frames = get_e2ap_info(pcap_path, e2ap_port)

    frame_to_msg = {fn: mt for fn, mt in frame_info}

    print(f"  tshark identified {len(e2ap_frames)} E2AP frames: {sorted(e2ap_frames)}")
    # scapy legge tutto il pcap, poi tengo solo i frame che sono e2ap
    all_pkts = rdpcap(pcap_path)

    result = []
    for i, pkt in enumerate(all_pkts):
        frame_num = i + 1
        if frame_num in e2ap_frames:
            msg_type = frame_to_msg.get(frame_num, "UNKNOWN")
            print(f"  Frame {frame_num}: {msg_type}")
            result.append((msg_type, pkt))

    return result

# fa una copia del pacchetto cambiandogli solo il tempo
def clone_pkt(pkt, new_time):
    p = copy.deepcopy(pkt)
    p.time = new_time
    return p

# cerca il primo pacchetto di un certo tipo, None se non c'e
def find_pkt_by_type(packets, msg_type):
    for mt, pkt in packets:
        if mt == msg_type:
            return pkt
    return None

# se traffico normale ricopio i pacchetti distanziandoli di 0.1s
def generate_normal(packets):
    result = []
    for i, (mt, pkt) in enumerate(packets):
        p = clone_pkt(pkt, float(i) * 0.1)
        result.append(p)
    return result

# attacco subscription flooding: dopo il traffico normale sparo tante subscription request ravvicinate
def generate_subscription_flooding(packets, flood_count):
    result = []
    t = 0.0
    for mt, pkt in packets:
        p = clone_pkt(pkt, t)
        result.append(p)
        t += 0.1

    sub_req = find_pkt_by_type(packets, "RIC SUBSCRIPTION REQUEST")
    if not sub_req:
        print("  Warning: no RIC SUBSCRIPTION REQUEST found — using first packet")
        sub_req = packets[0][1] if packets else None

    if sub_req:
        for _ in range(flood_count):
            p = clone_pkt(sub_req, t)
            result.append(p)
            t += 0.001

    print(f"  Subscription flooding: {len(packets)} legitimate + {flood_count} attack packets")
    return result

# attacco setup flooding: prendo i primi due pacchetti come setup normale e poi floddo di setup request
def generate_setup_flooding(packets, flood_count):
    result = []
    t = 0.0

    # Take first two packets as legitimate setup
    for mt, pkt in packets[:2]:
        p = clone_pkt(pkt, t)
        result.append(p)
        t += 0.05

    setup_req = find_pkt_by_type(packets, "E2 SETUP REQUEST")
    if not setup_req:
        print("  Warning: no E2 SETUP REQUEST found — using first packet")
        setup_req = packets[0][1] if packets else None

    if setup_req:
        for _ in range(flood_count):
            p = clone_pkt(setup_req, t)
            result.append(p)
            t += 0.001

    print(f"  Setup flooding: 2 legitimate + {flood_count} attack packets")
    return result

# attacco replay: dopo il traffico normale rimando piu volte subscription e indication gia visti
def generate_replay_attack(packets, flood_count):
    result = []
    t = 0.0
    for mt, pkt in packets:
        p = clone_pkt(pkt, t)
        result.append(p)
        t += 0.1

    sub_req    = find_pkt_by_type(packets, "RIC SUBSCRIPTION REQUEST")
    indication = find_pkt_by_type(packets, "RIC INDICATION")

    replay_pkts = [p for p in [sub_req, indication] if p is not None]
    if not replay_pkts:
        print("  Warning: no suitable packets for replay — using first two packets")
        replay_pkts = [pkt for _, pkt in packets[:2]]

    for _ in range(flood_count):
        for pkt in replay_pkts:
            p = clone_pkt(pkt, t)
            result.append(p)
            t += 0.002

    attack = flood_count * len(replay_pkts)
    print(f"  Replay attack: {len(packets)} legitimate + {attack} attack packets")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Generate E2AP attack pcap files from a real capture")
    parser.add_argument("--base-pcap", required=True)
    parser.add_argument("--flood-count", type=int, default=20)
    parser.add_argument("--output-dir", default=".")
    parser.add_argument("--port", type=int, default=36421)
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)
    # scorciatoia per mettere i file nella cartella di output
    def out(name):
        return os.path.join(args.output_dir, name)

    print(f"Loading E2AP packets from {args.base_pcap}...")
    packets = load_e2ap_packets(args.base_pcap, args.port)
    print(f"  Loaded {len(packets)} E2AP packets\n")

    if len(packets) < 2:
        print("Error: need at least 2 E2AP packets.")
        exit(1)

    # traffico normale di riferimento
    print("Generating normal traffic baseline...")
    normal = generate_normal(packets)
    wrpcap(out("normal_synthetic.pcap"), normal)
    print(f"  Saved {len(normal)} packets -> normal_synthetic.pcap\n")

    print("Attack 1: Subscription Flooding (CVE-2024-34034)...")
    flood = generate_subscription_flooding(packets, args.flood_count)
    wrpcap(out("attack_subscription_flooding.pcap"), flood)
    print(f"  Saved {len(flood)} packets -> attack_subscription_flooding.pcap\n")

    print("Attack 2: Setup Flooding...")
    setup_flood = generate_setup_flooding(packets, args.flood_count)
    wrpcap(out("attack_setup_flooding.pcap"), setup_flood)
    print(f"  Saved {len(setup_flood)} packets -> attack_setup_flooding.pcap\n")

    print("Attack 3: Replay Attack...")
    replay = generate_replay_attack(packets, args.flood_count)
    wrpcap(out("attack_replay.pcap"), replay)
    print(f"  Saved {len(replay)} packets -> attack_replay.pcap\n")

    print("Done.")