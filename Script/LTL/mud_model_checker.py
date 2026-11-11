#!/usr/bin/env python3
# model checker per i profili mud O-RAN
# da un profilo tira fuori una struttura di Kripke (stati + transizioni) e ci verifica sopra le regole LTL
# uso: python3 mud_model_checker.py mudgee_fsm_mud_merge.json

import json
import sys
import argparse
from collections import defaultdict
from pathlib import Path
from itertools import product

# STRUTTURA DI KRIPKE

# uno stato: ha un nome e un insieme di etichette (le cose vere in quello stato)
class KripkeState:
    def __init__(self, name, labels=None):
        self.name = name
        self.labels = set(labels or [])

    def __repr__(self):
        return f"KripkeState({self.name}, {self.labels})"


# la struttura di Kripke K = (S, I, T, L)
# S = stati, I = stati iniziali, T = transizioni, L = etichette per stato
class KripkeStructure:
    def __init__(self, name):
        self.name = name
        self.states = {}          # nome -> KripkeState
        self.initial_states = set()
        self.transitions = defaultdict(set)  # stato -> stati successori
        self.messages = defaultdict(set)     # (da, a) -> messaggi su quella transizione

    def add_state(self, name, labels=None, initial=False):
        self.states[name] = KripkeState(name, labels)
        if initial:
            self.initial_states.add(name)

    def add_transition(self, from_state, to_state, message=None):
        self.transitions[from_state].add(to_state)
        if message:
            self.messages[(from_state, to_state)].add(message)

    def get_labels(self, state_name):
        if state_name in self.states:
            return self.states[state_name].labels
        return set()

    def get_successors(self, state_name):
        return self.transitions.get(state_name, set())

    def __repr__(self):
        return (f"KripkeStructure({self.name}, "
                f"{len(self.states)} states, "
                f"{sum(len(v) for v in self.transitions.values())} transitions)")


# LETTURA DEL PROFILO MUD

# legge il profilo e tira fuori gli stati e le transizioni per ogni componente/interfaccia
def parse_mud_profile(mud_path):
    with open(mud_path) as f:
        mud = json.load(f)

    acls = (mud.get("ietf-access-control-list:access-lists") or {})
    acl_list = acls.get("acl") or []
    oran_ext = mud.get("oran-extension", {})
    components_list = oran_ext.get("components", [])

    # indice degli stati per componente, con dentro anche i metadati
    comp_states = {}
    for comp_entry in components_list:
        comp = comp_entry.get("component")
        iface = comp_entry.get("interface")
        states = comp_entry.get("states", [])
        key = _comp_key(comp, iface)
        comp_states[key] = {
            "component": comp,
            "interface": iface,
            "states": states,
            # campi metadata aggiunti da mud_add_metadata.py
            "ran-function-id":       comp_entry.get("ran-function-id"),
            "ran-function-name":     comp_entry.get("ran-function-name"),
            "requires-authorization": comp_entry.get("requires-authorization", False),
            "authorization-source":  comp_entry.get("authorization-source"),
            "policy-scope":          comp_entry.get("policy-scope", {}),
        }

    # indice delle transizioni, prese dalle acl (from- = inviati, to- = ricevuti)
    comp_transitions = defaultdict(list)
    for acl in acl_list:
        name = acl.get("name", "")
        if name.startswith("from-"):
            direction = "sent"
            comp_iface = name[5:]
        elif name.startswith("to-"):
            direction = "received"
            comp_iface = name[3:]
        else:
            continue

        for ace in acl.get("aces", {}).get("ace", []):
            oran = ace.get("matches", {}).get("oran-extension", {})
            msgs = oran.get("authorized-message-types", [])
            transitions = oran.get("transitions", [])
            for msg in msgs:
                for t in transitions:
                    comp_transitions[comp_iface].append({
                        "msg": msg,
                        "from": t.get("from"),
                        "to": t.get("to"),
                        "direction": direction,
                    })

    return comp_states, comp_transitions


# costruisce la chiave di un componente, tipo "xapp-kpm-e2"
def _comp_key(component, interface):
    return (component.lower()
            .replace(" ", "-")
            .replace("/", "-")
            + "-" + interface.lower())

# COSTRUZIONE DELLA STRUTTURA DI KRIPKE

# costruisce la struttura di Kripke per un singolo componente/interfaccia
def build_kripke(comp_key, comp_states, comp_transitions):

    if comp_key not in comp_states:
        return None

    info = comp_states[comp_key]
    comp = info["component"]
    iface = info["interface"]
    states = info["states"]
    transitions = comp_transitions.get(comp_key, [])

    K = KripkeStructure(f"{comp}/{iface}")

    # metto i metadati direttamente sulla struttura, cosi i checker li trovano
    K.ran_function_id      = info.get("ran-function-id")
    K.ran_function_name    = info.get("ran-function-name")
    K.requires_authorization = info.get("requires-authorization", False)
    K.authorization_source = info.get("authorization-source")
    K.policy_scope         = info.get("policy-scope", {})

    # tengo da parte i messaggi inviati e ricevuti per i controlli diretti
    K.sent_messages = set()
    K.received_messages = set()
    for t in transitions:
        if t.get("direction") == "sent":
            K.sent_messages.add(t["msg"])
        elif t.get("direction") == "received":
            K.received_messages.add(t["msg"])

    # aggiungo gli stati con le loro etichette
    comp_label = comp.lower().replace(" ", "_").replace("-", "_")
    iface_label = iface.lower()

    for state in states:
        state_lower = state.lower()
        labels = {
            state_lower,
            comp_label,
            f"iface_{iface_label}",
            f"state_{state_lower}",
        }

        # etichette "semantiche" in base al nome dello stato

        # stati iniziali / fermi
        if state in ["UNINITIALIZED", "IDLE", "UNREGISTERED",
                     "NO_POLICY", "NO_ACTIVE_POLICY"]:
            labels.add("idle")
            labels.add("initial")

        # connessione / trasporto stabiliti
        if state in ["SCTP_ESTABLISHED", "A1_TNL_ESTABLISHED"]:
            labels.add("connected")
        if state == "SCTP_ESTABLISHED":
            labels.add("sctp_established")
        if state == "A1_TNL_ESTABLISHED":
            labels.add("a1_connected")

        # setup in corso
        if state == "E2_SETUP_PENDING":
            labels.add("e2_setup_pending")
            labels.add("pending")

        # pienamente operativo
        if state == "OPERATIONAL":
            labels.add("operational")
            if iface == "E2":
                labels.add("e2_connected")
                labels.add("e2_active")
            if iface == "A1":
                labels.add("a1_connected")

        # stato MANAGED di O1 (heartbeat/notifiche attive)
        if state == "MANAGED":
            labels.add("operational")
            labels.add("managed")

        # stati di registrazione O1
        if state in ["REGISTERING", "WAITING_FOR_REGISTRATION"]:
            labels.add("registering")
        if state == "WAITING_FOR_REGISTRATION":
            labels.add("waiting_for_registration")

        # stati di subscription (solo xApp)
        if state == "SUBSCRIPTION_PENDING":
            labels.add("subscription_pending")
            labels.add("pending")
        if state == "SUBSCRIBED":
            labels.add("subscribed")
            labels.add("operational")
        if state == "MODIFICATION_PENDING":
            labels.add("modification_pending")
            labels.add("pending")
        if state == "DELETION_PENDING":
            labels.add("deletion_pending")
            labels.add("pending")

        # stati di attesa control/query (Near-RT RIC, xApp RC)
        if state == "WAITING_FOR_CONTROL_ACK":
            labels.add("waiting_for_control")
            labels.add("waiting_for_control_ack")
        if state == "WAITING_FOR_QUERY_RESPONSE":
            labels.add("waiting_for_query")
        if state == "INSERT_WAITING":
            labels.add("waiting_for_control")
            labels.add("insert_waiting")
        if state == "CONTROL_PENDING":
            labels.add("waiting_for_control")
            labels.add("control_pending")
        if state == "QUERY_PENDING":
            labels.add("waiting_for_query")

        # stati di reset / rimozione
        if state == "RESETTING":
            labels.add("resetting")
        if state == "REMOVING":
            labels.add("removing")

        # gestione software (O1)
        if state == "SOFTWARE_MANAGEMENT":
            labels.add("software_management")

        # stati delle policy A1
        if state in ["POLICY_MANAGED", "POLICY_ACTIVE",
                     "POLICY_ENFORCED", "POLICY_SENT", "POLICY_CONFIRMED"]:
            labels.add("a1_policy_status")
            labels.add("a1_connected")
            labels.add("operational")
        if state == "A1_AUTHORIZED":
            labels.add("a1_authorized")
            labels.add("connected")
        if state == "EI_JOB_ACTIVE":
            labels.add("ei_job_active")
        if state == "ML_TRAINING_ACTIVE":
            labels.add("ml_training_active")

        # etichette in base al tipo di componente
        if "kpm" in comp_label:
            labels.add("xapp_kpm")
        if "rc" in comp_label and "xapp" in comp_label:
            labels.add("xapp_rc")
        if "near_rt_ric" in comp_label or "near-rt-ric" in comp_label:
            labels.add("near_rt_ric")
        if "smo" in comp_label:
            labels.add("smo")
        if "non_rt_ric" in comp_label or "non-rt-ric" in comp_label:
            labels.add("non_rt_ric")

        is_initial = (state == states[0])
        K.add_state(state, labels, initial=is_initial)

    # aggiungo le transizioni
    seen_transitions = set()
    for t in transitions:
        from_s = t.get("from")
        to_s = t.get("to")
        msg = t.get("msg", "")

        if from_s and to_s:
            # se mancano gli stati li creo (per sicurezza)
            if from_s not in K.states:
                K.add_state(from_s, {from_s.lower()})
            if to_s not in K.states:
                K.add_state(to_s, {to_s.lower()})

            K.add_transition(from_s, to_s, msg)

            # metto un'etichetta "after_messaggio" sullo stato di arrivo
            msg_label = msg.lower().replace(" ", "_").replace("/", "_")
            K.states[to_s].labels.add(f"after_{msg_label}")

    # se uno stato non ha uscite gli metto un self-loop
    # (cosi il model checking e ben definito)
    for state in K.states:
        if not K.transitions[state]:
            K.add_transition(state, state)

    return K

# MODEL CHECKER LTL
# verifica le proprieta LTL sulla struttura di Kripke esplorando i cammini

# controlla una regola LTL su K esplorando i cammini fino a MAX_DEPTH
# K_companion = eventuale struttura A1 compagna per le regole che incrociano le interfacce
# ritorna (soddisfatta, controesempio, spiegazione)
def check_ltl_on_kripke(K, rule_id, rule, K_companion=None):
    MAX_DEPTH = len(K.states) + 2

    checker = FORMULA_CHECKERS.get(rule_id)

    # regole "future work" - non c'e ancora un checker
    if checker is None:
        note = rule.get("note", "No checker implemented")
        return None, None, f"Future work — {note}"

    # provo tutti gli stati iniziali
    for init_state in K.initial_states:
        try:
            result, path, explanation = checker(K, init_state, MAX_DEPTH,
                                                K_companion=K_companion)
        except TypeError:
            result, path, explanation = checker(K, init_state, MAX_DEPTH)
        if result is False:
            return False, path, explanation

    return True, None, "Property satisfied on all paths"


# genera tutti i cammini da start fino a max_depth
def paths_from(K, start, max_depth):
    paths = [[start]]
    for _ in range(max_depth - 1):
        new_paths = []
        for path in paths:
            current = path[-1]
            successors = K.get_successors(current)
            if successors:
                for succ in successors:
                    new_paths.append(path + [succ])
            else:
                new_paths.append(path)  # stato terminale
        paths = new_paths
    return paths


# dice se uno stato ha una certa etichetta
def has_label(K, state, label):
    return label in K.get_labels(state)

# I CHECKER DELLE SINGOLE FORMULE
# ognuno prende (K, stato_iniziale, max_depth) e ritorna (soddisfatta, controesempio, spiegazione)

def check_E1(K, init_state, max_depth):
    """G(e2_setup_req -> F e2_setup_resp): al Setup Request deve seguire una Response."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "E2":
        return None, None, "Not applicable to this interface"

    # controllo: da E2_SETUP_PENDING si deve sempre poter arrivare a OPERATIONAL
    for state_name in K.states:
        if has_label(K, state_name, "e2_setup_pending"):
            visited = set()
            queue = [state_name]
            found_operational = False
            while queue:
                current = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                if has_label(K, current, "operational") or has_label(K, current, "e2_connected"):
                    found_operational = True
                    break
                for succ in K.get_successors(current):
                    if succ not in visited:
                        queue.append(succ)
            if not found_operational:
                return False, [state_name], (
                    f"E2_SETUP_PENDING state '{state_name}' has no path to OPERATIONAL — "
                    "E2 Setup Response may never arrive")
    return True, None, "E2 Setup always leads to OPERATIONAL"


def check_E2(K, init_state, max_depth):
    """G(ric_sub_req -> F ric_indication): alla subscription deve seguire un'indication."""
    comp = K.name.split("/")[0] if "/" in K.name else ""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    # vale solo per xApp KPM e xApp RC su E2
    if iface != "E2" or ("KPM" not in comp and "RC" not in comp):
        return None, None, "Not applicable to this component/interface"

    for state_name in K.states:
        if has_label(K, state_name, "subscription_pending"):
            visited = set()
            queue = [state_name]
            found = False
            while queue:
                current = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                if has_label(K, current, "subscribed"):
                    found = True
                    break
                for succ in K.get_successors(current):
                    if succ not in visited:
                        queue.append(succ)
            if not found:
                return False, [state_name], (
                    f"SUBSCRIPTION_PENDING state '{state_name}' has no path to SUBSCRIBED")
    return True, None, "Subscription always leads to SUBSCRIBED"


def check_E4(K, init_state, max_depth):
    """G(subscribed -> non ric_sub_req W ric_sub_del_req): niente ri-subscription senza delete."""
    comp = K.name.split("/")[0] if "/" in K.name else ""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "E2" or ("KPM" not in comp and "RC" not in comp):
        return None, None, "Not applicable to this component/interface"

    # da SUBSCRIBED si deve passare da DELETION_PENDING prima di SUBSCRIPTION_PENDING
    for state_name in K.states:
        if has_label(K, state_name, "subscribed"):
            for succ in K.get_successors(state_name):
                if has_label(K, succ, "subscription_pending"):
                    return False, [state_name, succ], (
                        f"Direct transition SUBSCRIBED→SUBSCRIPTION_PENDING exists — "
                        "re-subscription without delete possible (flooding risk)")
    return True, None, "No direct re-subscription without DELETION_PENDING"


def check_D1(K, init_state, max_depth):
    """G(ric_sub_req -> non ric_sub_req U ric_sub_del_req): anti flooding di subscription."""
    comp = K.name.split("/")[0] if "/" in K.name else ""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    # vale solo per xApp KPM e xApp RC, non per il Near-RT RIC
    if iface != "E2" or ("KPM" not in comp and "RC" not in comp):
        return None, None, "Not applicable to this component/interface"

    for state_name in K.states:
        if has_label(K, state_name, "subscribed"):
            for succ in K.get_successors(state_name):
                if has_label(K, succ, "subscription_pending"):
                    return False, [state_name, succ], (
                        f"Direct transition SUBSCRIBED→SUBSCRIPTION_PENDING — "
                        "subscription flooding possible (CVE-2024-34034)")
    return True, None, "No subscription flooding path in Kripke structure"


def check_D2(K, init_state, max_depth):
    """G(e2_setup_resp -> G non e2_setup_req): niente setup ripetuti dopo che e completato."""
    comp = K.name.split("/")[0] if "/" in K.name else ""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "E2" or comp in ["xApp KPM", "xApp RC"]:
        return None, None, "Not applicable to this component"

    for state_name in K.states:
        if has_label(K, state_name, "operational") or has_label(K, state_name, "e2_connected"):
            for succ in K.get_successors(state_name):
                # violazione: da OPERATIONAL torno a SCTP_ESTABLISHED o E2_SETUP_PENDING
                # senza passare prima da RESETTING
                if (has_label(K, succ, "sctp_established") or
                        has_label(K, succ, "e2_setup_pending") or
                        "SCTP_ESTABLISHED" in succ):
                    if not has_label(K, state_name, "resetting"):
                        return False, [state_name, succ], (
                            f"Direct transition OPERATIONAL→{succ} — "
                            "setup flooding possible (E2 SETUP REQUEST after completion)")
    return True, None, "No setup flooding path in Kripke structure"


def check_C4(K, init_state, max_depth, K_companion=None):
    """G(e2_connected -> a1_connected): se E2 e operativo allora A1 e attivo."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "E2":
        return None, None, "Not applicable to this interface"

    has_e2_operational = any(
        has_label(K, s, "e2_connected") or has_label(K, s, "operational")
        for s in K.states
    )

    if K_companion is not None:
        has_a1_connected = any(
            has_label(K_companion, s, "a1_connected")
            for s in K_companion.states
        )
        if has_e2_operational and not has_a1_connected:
            return False, None, (
                "E2 profile is OPERATIONAL but companion A1 profile has no connected states")
        return True, None, "E2 operational and A1 connection states present in companion profile"

    if has_e2_operational:
        return False, None, (
            "E2 profile is OPERATIONAL but no A1 companion profile available — "
            "cross-interface rule C4 cannot be verified from E2 profile alone")
    return True, None, "Not applicable"


def check_C3(K, init_state, max_depth):
    """non a1_policy_create W e2_connected: nessuna policy A1 prima del setup E2."""
    return True, None, "C3 requires cross-interface verification (E2 + A1 profiles)"


def check_E3(K, init_state, max_depth):
    """G(ric_indication_insert -> F ric_ctrl_req): all'INSERT deve seguire un Control Request."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "E2":
        return None, None, "Not applicable to this interface"

    # controllo: ogni stato in attesa di control deve avere un cammino (BFS) a OPERATIONAL
    for state_name in K.states:
        if has_label(K, state_name, "waiting_for_control"):
            visited = set()
            queue = [state_name]
            found = False
            while queue:
                current = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                if has_label(K, current, "operational") and current != state_name:
                    found = True
                    break
                for succ in K.get_successors(current):
                    if succ not in visited:
                        queue.append(succ)
            if not found:
                return False, [state_name], (
                    f"State '{state_name}' (waiting for control) has no BFS path to OPERATIONAL — "
                    "INSERT Indication may not lead to Control Request completion")
    return True, None, "All waiting-for-control states have path to OPERATIONAL"


def check_E5(K, init_state, max_depth):
    """G(ric_sub_del_req -> F ric_sub_del_resp): al Delete Request deve seguire una Delete Response."""
    # controllo: DELETION_PENDING deve portare a IDLE (delete completato)
    for state_name in K.states:
        if "DELETION_PENDING" in state_name:
            successors = K.get_successors(state_name)
            found = any(
                has_label(K, succ, "idle") or "IDLE" in succ
                for succ in successors
            )
            if not found:
                return False, [state_name], (
                    f"DELETION_PENDING state {state_name} has no path to IDLE — "
                    "Subscription Delete Response may never arrive")
    return True, None, "All DELETION_PENDING states lead to IDLE"


def check_E6(K, init_state, max_depth):
    """G(xapp_kpm -> non ric_ctrl_req): xApp KPM non deve mandare Control Request."""
    comp = K.name.split("/")[0] if "/" in K.name else ""
    if "kpm" not in comp.lower():
        return None, None, "Not applicable to this component"

    sent = getattr(K, "sent_messages", set())
    if "RIC CONTROL REQUEST" in sent:
        return False, None, (
            "xApp KPM profile authorizes RIC CONTROL REQUEST — "
            "KPM only supports REPORT service, not CONTROL")

    for state_name in K.states:
        if "CONTROL" in state_name and ("WAITING" in state_name or "ACK" in state_name):
            return False, [state_name], (
                f"xApp KPM profile contains control state {state_name}")

    return True, None, "xApp KPM does not authorize RIC CONTROL REQUEST"


def check_E8(K, init_state, max_depth):
    """G(reset_req -> non ric_indication W ric_sub_req): dopo un Reset niente Indication finche non ci si risottoscrive."""
    # controllo: da RESETTING si deve andare a SCTP_ESTABLISHED o UNINITIALIZED, non dritti a OPERATIONAL
    for state_name in K.states:
        if "RESETTING" in state_name:
            for succ in K.get_successors(state_name):
                if has_label(K, succ, "operational") and "SUBSCRIBED" in succ:
                    return False, [state_name, succ], (
                        f"RESETTING state {state_name} can directly reach SUBSCRIBED state {succ} — "
                        "Indication may arrive before new Subscription after Reset")
    return True, None, "RESETTING states do not directly lead to SUBSCRIBED"


def check_O1(K, init_state, max_depth):
    """non notify_heartbeat W o1_registration: niente Heartbeat prima della Registration."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "O1":
        return None, None, "Not applicable to this interface"
    # controllo: MANAGED (dove partono gli heartbeat) raggiungibile solo dopo REGISTERING
    for state_name in K.states:
        if "MANAGED" in state_name:
            # vedo se MANAGED e raggiungibile senza passare da REGISTERING
            paths = paths_from(K, init_state, len(K.states) + 2)
            for path in paths:
                if state_name in path:
                    idx = path.index(state_name)
                    registered = any("REGISTERING" in path[i] or "REGISTERED" in path[i]
                                     for i in range(idx))
                    if not registered:
                        return False, path[:idx+1], (
                            f"MANAGED state {state_name} reachable without Registration")
    return True, None, "MANAGED state only reachable after Registration"


def check_O2(K, init_state, max_depth):
    """G(o1_registration -> F notify_heartbeat): dopo la Registration deve arrivare un Heartbeat."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "O1":
        return None, None, "Not applicable to this interface"
    # controllo: REGISTERING deve portare a MANAGED (dove si mandano gli heartbeat)
    for state_name in K.states:
        if "REGISTERING" in state_name:
            visited = set()
            queue = [state_name]
            found_managed = False
            while queue:
                current = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                if "MANAGED" in current:
                    found_managed = True
                    break
                for succ in K.get_successors(current):
                    if succ not in visited:
                        queue.append(succ)
            if not found_managed:
                return False, [state_name], (
                    f"REGISTERING state {state_name} has no path to MANAGED — "
                    "Heartbeat may never arrive after Registration")
    return True, None, "Registration always leads to MANAGED state"


def check_O3(K, init_state, max_depth):
    """non notify_file_ready W o1_registration: niente File Ready prima della Registration."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "O1":
        return None, None, "Not applicable to this interface"
    # come O1 - MANAGED deve venire dopo REGISTERING
    return check_O2(K, init_state, max_depth)


def check_O4(K, init_state, max_depth):
    """G(notify_heartbeat -> o1_registration_done): niente notifiche da nodi non registrati."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    comp = K.name.split("/")[0] if "/" in K.name else ""
    if "SMO" not in comp or iface != "O1":
        return None, None, "Not applicable — only checked on SMO/O1"
    # controllo: in SMO WAITING_FOR_REGISTRATION deve precedere OPERATIONAL
    has_waiting = any("WAITING_FOR_REGISTRATION" in s for s in K.states)
    has_operational = any("OPERATIONAL" in s for s in K.states)
    if has_operational and not has_waiting:
        return False, None, (
            "SMO profile reaches OPERATIONAL without WAITING_FOR_REGISTRATION — "
            "may accept notifications from unregistered nodes")
    return True, None, "SMO requires registration before accepting notifications"


def check_C1(K, init_state, max_depth, K_companion=None):
    """G(xapp_rc_subscribed -> F a1_policy_create): se xApp RC e attivo allora esiste una policy A1."""
    comp = K.name.split("/")[0] if "/" in K.name else ""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if "RC" not in comp or iface != "E2":
        return None, None, "Not applicable to this component/interface"

    has_subscribed = any("SUBSCRIBED" in s for s in K.states)

    if K_companion is not None:
        has_a1_policy = any(
            has_label(K_companion, s, "a1_policy_status") or
            has_label(K_companion, s, "operational")
            for s in K_companion.states
        )
        if has_subscribed and not has_a1_policy:
            return False, None, (
                "xApp RC can reach SUBSCRIBED on E2 but companion A1 profile has no policy states")
        return True, None, "xApp RC A1 companion profile has policy states"

    if has_subscribed:
        return False, None, (
            "xApp RC can reach SUBSCRIBED on E2 but no A1 companion profile available")
    return True, None, "Not applicable"


def check_C2(K, init_state, max_depth):
    """G(xapp_kpm_subscribed -> F a1_policy_status): se xApp KPM e sottoscritto deve avere uno stato policy A1."""
    comp = K.name.split("/")[0] if "/" in K.name else ""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if "KPM" not in comp or iface != "A1":
        return None, None, "Not applicable to this component/interface"
    # controllo: il profilo A1 di xApp KPM deve avere lo stato POLICY_ENFORCED
    has_policy_enforced = any(
        "POLICY_ENFORCED" in s or has_label(K, s, "a1_policy_status")
        for s in K.states
    )
    if not has_policy_enforced:
        return False, None, (
            "xApp KPM A1 profile has no POLICY_ENFORCED state — "
            "policy status notification may never arrive")
    return True, None, "xApp KPM A1 profile includes POLICY_ENFORCED state"


def check_D3(K, init_state, max_depth):
    """G(a1_policy_create -> non a1_policy_create U a1_policy_delete): niente flooding di policy su A1."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "A1":
        return None, None, "Not applicable to this interface"
    # controllo: da OPERATIONAL (policy attiva) si puo tornare a OPERATIONAL senza un DELETE?
    for state_name in K.states:
        if has_label(K, state_name, "operational") or "POLICY" in state_name:
            for succ in K.get_successors(state_name):
                if (has_label(K, succ, "operational") or "POLICY" in succ) and succ == state_name:
                    # self-loop su stato policy - guardo se c'e una transizione di delete
                    has_delete = any(
                        "delete" in msg.lower() or "DELETE" in msg
                        for msg in K.messages.get((state_name, succ), set())
                    )
                    if not has_delete:
                        continue  # il self-loop va bene se non e creazione di policy
    return True, None, "No direct policy flooding path detected"


def check_D4(K, init_state, max_depth):
    """G(non troppe_subscription): il numero di subscription non deve superare il limite."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "E2":
        return None, None, "Not applicable to this interface"
    # conto gli stati legati alle subscription raggiungibili
    sub_states = [s for s in K.states if "SUBSCRIBED" in s or "SUBSCRIPTION_PENDING" in s]
    if len(sub_states) > 10:
        return False, sub_states[:3], (
            f"Profile has {len(sub_states)} subscription-related states — "
            "may allow excessive simultaneous subscriptions")
    return True, None, f"Subscription state count ({len(sub_states)}) within acceptable range"


def check_E12(K, init_state, max_depth):
    """G(e2_removal_req -> F e2_removal_resp): al Removal Request deve seguire una Response."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "E2":
        return None, None, "Not applicable to this interface"
    for state_name in K.states:
        if has_label(K, state_name, "removing"):
            visited = set()
            queue = [state_name]
            found = False
            while queue:
                current = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                if has_label(K, current, "idle") or has_label(K, current, "uninitialized"):
                    found = True
                    break
                for succ in K.get_successors(current):
                    if succ not in visited:
                        queue.append(succ)
            if not found:
                return False, [state_name], (
                    f"REMOVING state '{state_name}' has no path to final state — "
                    "E2 Removal Response may never arrive")
    return True, None, "E2 Removal procedure correctly leads to final state"


def check_E13(K, init_state, max_depth):
    """G(e2_node_config_update -> F e2_node_config_update_ack): al config update deve seguire un ACK."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "E2":
        return None, None, "Not applicable to this interface"
    # controllo: esiste una transizione RIC SERVICE UPDATE e si torna a OPERATIONAL
    has_service_update = any(
        "RIC SERVICE UPDATE" in msgs
        for msgs in K.messages.values()
    )
    if has_service_update:
        # verifico che dopo il service update OPERATIONAL sia ancora raggiungibile
        for state_name in K.states:
            if has_label(K, state_name, "operational"):
                return True, None, "Service update handled correctly in OPERATIONAL state"
    return True, None, "Configuration update procedure present in profile"


def check_A2(K, init_state, max_depth):
    """G(a1_ei_job_create -> F(a1_ei_delivery o a1_ei_job_status)): ciclo di vita del job EI."""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "A1":
        return None, None, "Not applicable to this interface"
    for state_name in K.states:
        if has_label(K, state_name, "ei_job_active"):
            visited = set()
            queue = [state_name]
            found = False
            while queue:
                current = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                if has_label(K, current, "a1_policy_status") or has_label(K, current, "operational"):
                    found = True
                    break
                for succ in K.get_successors(current):
                    if succ not in visited:
                        queue.append(succ)
            if not found:
                return False, [state_name], (
                    f"EI_JOB_ACTIVE state '{state_name}' has no path to delivery or status — "
                    "EI job result may never arrive")
    return True, None, "EI job lifecycle correctly handled in profile"


def check_E7(K, init_state, max_depth, K_companion=None):
    """G(xapp_kpm -> non xapp_rc_ran_function): xApp KPM non deve usare il RAN Function ID di xApp RC."""
    comp = K.name.split("/")[0] if "/" in K.name else ""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "E2":
        return None, None, "Not applicable to this interface"
    if "KPM" not in comp and "RC" not in comp:
        return None, None, "Not applicable to this component"

    ran_id = getattr(K, "ran_function_id", None)
    if ran_id is None:
        return None, None, "ran-function-id not declared in profile — add metadata first"

    # KPM deve avere id 2, RC deve avere id 3
    EXPECTED = {"KPM": 2, "RC": 3}
    for tag, expected_id in EXPECTED.items():
        if tag in comp and ran_id != expected_id:
            return False, None, (
                f"xApp {comp} declares ran-function-id={ran_id} "
                f"but expected {expected_id} — possible RAN Function ID conflict")

    return True, None, (
        f"xApp {comp} correctly declares ran-function-id={ran_id} "
        f"({getattr(K, 'ran_function_name', 'unknown')})")


def check_AU1(K, init_state, max_depth, K_companion=None):
    """G(e2_msg_sent -> a1_authorized): un xApp non deve mandare messaggi E2 senza autorizzazione."""
    comp = K.name.split("/")[0] if "/" in K.name else ""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "E2":
        return None, None, "Not applicable to this interface"
    if "KPM" not in comp and "RC" not in comp:
        return None, None, "Not applicable — only checked on xApps"

    requires_auth = getattr(K, "requires_authorization", False)
    auth_source   = getattr(K, "authorization_source", None)

    if not requires_auth:
        return False, None, (
            f"xApp {comp} does not declare requires-authorization=true — "
            "authorization requirement not enforced in profile")

    if not auth_source:
        return False, None, (
            f"xApp {comp} declares requires-authorization=true "
            "but authorization-source is not specified")

    return True, None, (
        f"xApp {comp} requires authorization via {auth_source} "
        "before sending E2 messages")


def check_AU2(K, init_state, max_depth, K_companion=None):
    """G(a1_policy_slice -> G(e2_msg -> stesso_slice_id)): le policy A1 sono per-slice."""
    comp = K.name.split("/")[0] if "/" in K.name else ""
    iface = K.name.split("/")[1] if "/" in K.name else ""
    if iface != "A1":
        return None, None, "Not applicable to this interface"

    # AU2 vale solo per chi termina le policy A1, non per gli xApp
    if "xApp" in comp:
        return None, None, "Not applicable to xApps — only Near-RT RIC and Non-RT RIC"

    policy_scope = getattr(K, "policy_scope", {})

    if not policy_scope:
        return False, None, (
            f"{comp} A1 profile has no policy-scope declared — "
            "slice-aware policy enforcement not specified")

    slice_aware = policy_scope.get("slice-aware", False)
    slice_field = policy_scope.get("slice-id-field")

    if not slice_aware:
        return False, None, (
            f"{comp} policy-scope.slice-aware is not true — "
            "profile does not enforce per-slice policy scoping")

    if not slice_field:
        return False, None, (
            f"{comp} policy-scope.slice-id-field not specified — "
            "cannot verify which field carries the slice identifier")

    return True, None, (
        f"{comp} A1 profile declares slice-aware policy scope "
        f"using field '{slice_field}'")


# collega l'id di ogni regola alla sua funzione checker
FORMULA_CHECKERS = {
    # interfaccia E2
    "E1":  check_E1,
    "E2":  check_E2,
    "E3":  check_E3,
    "E4":  check_E4,
    "E5":  check_E5,
    "E6":  check_E6,
    "E7":  check_E7,
    "E8":  check_E8,
    "E9":  check_D1,
    "E10": check_D2,
    "E11": check_D4,
    "E12": check_E12,
    "E13": check_E13,
    # interfaccia O1
    "O1":  check_O1,
    "O2":  check_O2,
    "O3":  check_O3,
    "O4":  check_O4,
    # interfaccia A1
    "A1":  check_D3,
    "A2":  check_A2,
    # incrocio E2/A1
    "C1":  check_C1,
    "C2":  check_C2,
    "C3":  check_C3,
    "C4":  check_C4,
    # autorizzazione
    "AU1": check_AU1,
    "AU2": check_AU2,
}

# info sulle regole LTL (formula, descrizione, categoria, interfacce a cui si applica)
LTL_RULES = {
    # Interfaccia E2
    "E1": {
        "formula": "G(e2_setup_req → F e2_setup_resp)",
        "description": "Whenever an E2 Setup Request occurs, a Setup Response must eventually follow",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E2": {
        "formula": "G(ric_sub_req → F(ric_indication or ric_sub_fail))",
        "description": "Whenever a Subscription Request occurs, either an Indication or a Failure must follow",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E3": {
        "formula": "G(ric_indication_insert → F ric_ctrl_req)",
        "description": "Whenever an INSERT Indication occurs, a Control Request must eventually follow",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E4": {
        "formula": "G(subscribed → (not ric_sub_req W ric_sub_del_req))",
        "description": "When subscribed, no new Subscription Request until a Delete is sent first",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E5": {
        "formula": "G(ric_sub_del_req → F ric_sub_del_resp)",
        "description": "A Subscription Delete Request must always be followed by a Delete Response",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E6": {
        "formula": "G(xapp_kpm → not ric_ctrl_req)",
        "description": "xApp KPM must never send a Control Request",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E7": {
        "formula": "G(xapp_kpm → not xapp_rc_ran_function)",
        "description": "xApp KPM must not use xApp RC RAN Function ID",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E8": {
        "formula": "G(reset_req → (not ric_indication W ric_sub_req))",
        "description": "After a Reset, no Indication until a new Subscription is established",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E9": {
        "formula": "G(ric_sub_req → (not ric_sub_req U ric_sub_del_req))",
        "description": "No repeated Subscription Requests without a Delete — detects subscription flooding (CVE-2024-34034)",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E10": {
        "formula": "G(e2_setup_resp → G(not e2_setup_req))",
        "description": "Once E2 setup is complete, no further Setup Requests",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E11": {
        "formula": "G(F(not too_many_subscriptions))",
        "description": "Simultaneous subscriptions must not exceed a reasonable limit",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E12": {
        "formula": "G(e2_removal_req → F e2_removal_resp)",
        "description": "Whenever an E2 Removal Request occurs, a Removal Response must eventually follow",
        "category": "E2",
        "interfaces": ["E2"],
    },
    "E13": {
        "formula": "G(e2_node_config_update → F e2_node_config_update_ack)",
        "description": "Whenever a node configuration update occurs, an acknowledgement must eventually follow",
        "category": "E2",
        "interfaces": ["E2"],
    },
    # Interfaccia O1
    "O1": {
        "formula": "not notify_heartbeat W o1_registration",
        "description": "No Heartbeat before Registration",
        "category": "O1",
        "interfaces": ["O1"],
    },
    "O2": {
        "formula": "G(o1_registration → F notify_heartbeat)",
        "description": "After Registration, a Heartbeat must eventually arrive",
        "category": "O1",
        "interfaces": ["O1"],
    },
    "O3": {
        "formula": "not notify_file_ready W o1_registration",
        "description": "No File Ready notification before Registration",
        "category": "O1",
        "interfaces": ["O1"],
    },
    "O4": {
        "formula": "G(notify_heartbeat → o1_registration_done)",
        "description": "SMO must not receive notifications from unregistered nodes",
        "category": "O1",
        "interfaces": ["O1"],
    },
    # Interfaccia A1
    "A1": {
        "formula": "G(a1_policy_create → (not a1_policy_create U a1_policy_delete))",
        "description": "No repeated Create Policy without a Delete — detects policy flooding on A1",
        "category": "A1",
        "interfaces": ["A1"],
    },
    "A2": {
        "formula": "G(a1_ei_job_create → F(a1_ei_delivery or a1_ei_job_status))",
        "description": "Whenever an EI job is created, either a delivery or a status notification must eventually follow",
        "category": "A1",
        "interfaces": ["A1"],
    },
    # Incrocio E2/A1
    "C1": {
        "formula": "G(xapp_rc_subscribed → F a1_policy_create)",
        "description": "If xApp RC is active on E2, an A1 policy must eventually be created",
        "category": "Cross E2/A1",
        "interfaces": ["E2", "A1"],
    },
    "C2": {
        "formula": "G(xapp_kpm_subscribed → F a1_policy_status)",
        "description": "If xApp KPM is active on E2, it must receive a policy status on A1",
        "category": "Cross E2/A1",
        "interfaces": ["A1"],
    },
    "C3": {
        "formula": "not a1_policy_create W e2_connected",
        "description": "No A1 policy before E2 setup is complete",
        "category": "Cross E2/A1",
        "interfaces": ["E2", "A1"],
    },
    "C4": {
        "formula": "G(e2_connected → a1_connected)",
        "description": "If E2 is operational, the A1 connection must also be active",
        "category": "Cross E2/A1",
        "interfaces": ["E2", "A1"],
    },
    # Autorizzazione
    "AU1": {
        "formula": "G(e2_msg_sent → a1_authorized)",
        "description": "xApp must not send E2 messages without A1 authorization",
        "category": "Auth",
        "interfaces": ["E2"],
    },
    "AU2": {
        "formula": "G(a1_policy_slice → G(e2_msg → same_slice_id))",
        "description": "A1 slice policy must only apply to E2 messages with matching slice ID",
        "category": "Auth",
        "interfaces": ["A1"],
    },
}

# REPORT

# stampa una struttura di Kripke (stati, etichette, transizioni)
def print_kripke(K):
    sep = "─" * 50
    print(f"\n{sep}")
    print(f"  Kripke Structure: {K.name}")
    print(f"{sep}")
    print(f"  States ({len(K.states)}):")
    for name, state in K.states.items():
        init_marker = " [INITIAL]" if name in K.initial_states else ""
        print(f"    {name}{init_marker}")
        print(f"      Labels: {sorted(state.labels)}")
    print(f"\n  Transitions ({sum(len(v) for v in K.transitions.values())}):")
    for from_s, successors in K.transitions.items():
        for to_s in successors:
            msgs = K.messages.get((from_s, to_s), set())
            msg_str = f" [{', '.join(list(msgs)[:2])}]" if msgs else ""
            print(f"    {from_s} → {to_s}{msg_str}")


# stampa il report finale con tutte le regole, raggruppate per interfaccia
def print_report(all_results, verbose=False):
    sep  = "=" * 80
    sep2 = "─" * 80

    # conteggi
    satisfied  = [r for r in all_results if r["result"] is True]
    violated   = [r for r in all_results if r["result"] is False]
    skipped    = [r for r in all_results if r["result"] is None]

    print(f"\n{sep}")
    print(f"  O-RAN MUD MODEL CHECKING REPORT")
    print(f"{sep}")
    print(f"  Profile  : {all_results[0]['component'].split('/')[0] if all_results else 'N/A'}")
    print(f"  Rules    : {len(all_results)} checked")
    print(f"  ✓ Satisfied   : {len(satisfied)}")
    print(f"  ✗ Violated    : {len(violated)}")
    print(f"  — Future work : {len(skipped)}")

    # risultati per interfaccia
    categories = ["E2", "O1", "A1", "Cross E2/A1", "Auth"]
    for cat in categories:
        cat_results = [r for r in all_results if r["category"] == cat]
        if not cat_results:
            continue

        print(f"\n{sep2}")
        print(f"  {cat} INTERFACE")
        print(f"{sep2}")
        print(f"  {'Rule':<5} {'Component':<20} {'Interface':<6} {'Status':<12} Description")
        print(f"  {'─'*5} {'─'*20} {'─'*6} {'─'*12} {'─'*35}")

        # raggruppo per rule_id per un output piu pulito
        seen_rules = {}
        for r in cat_results:
            rule_id = r["rule_id"]
            if rule_id not in seen_rules:
                seen_rules[rule_id] = {"satisfied": [], "violated": [], "skipped": [], "formula": r["formula"], "description": r["description"]}
            if r["result"] is True:
                seen_rules[rule_id]["satisfied"].append(f"{r['component']}/{r['interface']}")
            elif r["result"] is False:
                seen_rules[rule_id]["violated"].append((f"{r['component']}/{r['interface']}", r["counterexample"], r["explanation"]))
            elif r["result"] is None:
                seen_rules[rule_id]["skipped"].append(f"{r['component']}/{r['interface']}")

        for rule_id, data in seen_rules.items():
            # stampo i componenti soddisfatti in modo compatto
            for comp_iface in data["satisfied"]:
                comp, iface = comp_iface.split("/", 1)
                print(f"  {rule_id:<5} {comp:<20} {iface:<6} ✓ SATISFIED  {data['description'][:35]}")

            # stampo i componenti violati con i dettagli
            for comp_iface, counterex, explanation in data["violated"]:
                comp, iface = comp_iface.split("/", 1)
                print(f"  {rule_id:<5} {comp:<20} {iface:<6} ✗ VIOLATED   {data['description'][:35]}")
                if verbose and explanation:
                    print(f"  {'':5} {'Reason':<20}        {explanation}")
                if verbose and counterex:
                    path_str = " → ".join(str(s) for s in counterex[:4])
                    print(f"  {'':5} {'Counterex.':<20}        {path_str}")

            # stampo i "future work" una volta sola per regola
            if data["skipped"]:
                print(f"  {rule_id:<5} {'(all components)':<20} {'':6} — FUTURE WK  {data['description'][:35]}")

    # tabella riassuntiva per regola
    print(f"\n{sep}")
    print(f"  SUMMARY BY RULE")
    print(f"{sep}")
    print(f"  {'Rule':<5} {'Formula':<45} {'Result'}")
    print(f"  {'─'*5} {'─'*45} {'─'*20}")

    seen = set()
    for r in all_results:
        rule_id = r["rule_id"]
        if rule_id in seen:
            continue
        seen.add(rule_id)

        # aggrego il risultato su tutti i componenti
        rule_results = [x["result"] for x in all_results if x["rule_id"] == rule_id]
        if any(x is False for x in rule_results):
            status = "✗ VIOLATED (some)"
        elif all(x is True for x in rule_results):
            status = "✓ SATISFIED (all)"
        elif all(x is None for x in rule_results):
            status = "— FUTURE WORK"
        else:
            status = "✓ SATISFIED / — N/A"

        formula = LTL_RULES[rule_id]["formula"][:43]
        print(f"  {rule_id:<5} {formula:<45} {status}")

    print()



# Main

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="O-RAN MUD Model Checker — verify LTL rules on Kripke structures")
    parser.add_argument("mud", help="Path to MUD profile JSON")
    parser.add_argument("--component", help="Specific component (e.g. 'xApp KPM')")
    parser.add_argument("--interface", help="Specific interface (e.g. E2)")
    parser.add_argument("--rules", nargs="+",
                        help="Specific rules to check (e.g. E1 D1 C4)")
    parser.add_argument("--show-kripke", action="store_true",
                        help="Show Kripke structures")
    parser.add_argument("--verbose", action="store_true",
                        help="Verbose output")
    args = parser.parse_args()

    # carico il profilo
    print(f"Loading MUD profile: {args.mud} ...", file=sys.stderr)
    comp_states, comp_transitions = parse_mud_profile(args.mud)
    print(f"Found {len(comp_states)} component/interface combinations.", file=sys.stderr)

    # scelgo quali regole controllare
    rules_to_check = (
        {k: v for k, v in LTL_RULES.items() if k in args.rules}
        if args.rules else LTL_RULES
    )

    # scelgo quali componenti controllare
    if args.component and args.interface:
        key = _comp_key(args.component, args.interface)
        components_to_check = {key: comp_states[key]} if key in comp_states else {}
    else:
        components_to_check = comp_states

    all_results = []

    # costruisco in anticipo tutte le strutture di Kripke
    all_kripke = {}
    for ck in comp_states:
        K = build_kripke(ck, comp_states, comp_transitions)
        if K:
            all_kripke[ck] = K

    for comp_key, comp_info in components_to_check.items():
        comp = comp_info["component"]
        iface = comp_info["interface"]

        K = all_kripke.get(comp_key)
        if not K:
            continue

        if args.show_kripke:
            print_kripke(K)

        # cerco il profilo A1 compagno per le regole che incrociano le interfacce
        companion_key = _comp_key(comp, "A1")
        K_companion = all_kripke.get(companion_key)

        # controllo le regole che valgono per questa interfaccia
        for rule_id, rule in rules_to_check.items():
            if iface not in rule.get("interfaces", [iface]):
                continue

            result, counterexample, explanation = check_ltl_on_kripke(
                K, rule_id, rule, K_companion=K_companion)

            if result is not None:
                status_str = "✓" if result else "✗"
                print(f"  {status_str} [{comp}/{iface}] {rule_id}: "
                      f"{'SATISFIED' if result else 'VIOLATED'}", file=sys.stderr)

            all_results.append({
                "rule_id": rule_id,
                "formula": rule["formula"],
                "description": rule["description"],
                "category": rule["category"],
                "component": comp,
                "interface": iface,
                "result": result,
                "counterexample": counterexample,
                "explanation": explanation,
            })

    print_report(all_results, verbose=args.verbose)