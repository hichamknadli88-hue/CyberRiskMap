import os

import pandas as pd
import requests
import streamlit as st

# Adresse de l'API FastAPI (lancee avec: uvicorn app.main:app --reload)
API_URL = os.getenv("API_URL", "http://127.0.0.1:8000")

st.set_page_config(page_title="Cyber Risk Map - P15", page_icon="🛡️", layout="wide")


# ---------------------------------------------------------------
# Appel de l'API avec gestion d'erreurs
# ---------------------------------------------------------------
def api_get(path: str, **params):
    try:
        r = requests.get(f"{API_URL}{path}", params=params, timeout=30)
        r.raise_for_status()
        return r.json()
    except requests.exceptions.ConnectionError:
        st.error(
            f"Impossible de joindre l'API sur {API_URL}. "
            "Verifie que FastAPI et Neo4j sont lances."
        )
    except requests.exceptions.HTTPError as e:
        try:
            detail = e.response.json().get("detail", str(e))
        except Exception:
            detail = str(e)
        st.error(f"Erreur API : {detail}")
    except Exception as e:
        st.error(f"Erreur inattendue : {e}")
    return None


@st.cache_data(ttl=60)
def charger_machines():
    try:
        r = requests.get(f"{API_URL}/machines", timeout=30)
        r.raise_for_status()
        return r.json()
    except Exception:
        return []


def choisir_machine(label: str, key: str, defaut: str | None = None):
    machines = charger_machines()
    noms = [m["hostname"] for m in machines]
    if not noms:
        st.warning("Aucune machine chargee : l'API est-elle demarree ?")
        return None
    index = noms.index(defaut) if defaut in noms else 0
    return st.selectbox(label, noms, index=index, key=key)


def dessiner_chemins(chemins: list[list[str]], cible: str | None = None):
    """Dessine des chemins (listes de hostnames) avec Graphviz."""
    lignes = [
        "digraph G {",
        "rankdir=LR;",
        'node [shape=box, style="rounded,filled", fillcolor="#eef2f7"];',
    ]
    for chemin in chemins:
        for a, b in zip(chemin[:-1], chemin[1:]):
            lignes.append(f'"{a}" -> "{b}";')
        if chemin:
            lignes.append(f'"{chemin[0]}" [fillcolor="#ffe3a3"];')
    if cible:
        lignes.append(f'"{cible}" [fillcolor="#ffb3b3"];')
    lignes.append("}")
    st.graphviz_chart("\n".join(lignes), width="stretch")


def afficher_machines(machines: list[dict]):
    if not machines:
        st.info("Aucune machine dans ce resultat.")
        return
    st.dataframe(pd.DataFrame(machines), width="stretch", hide_index=True)


# ---------------------------------------------------------------
# Pages
# ---------------------------------------------------------------
def page_inventaire():
    st.header("Inventaire des machines")
    machines = charger_machines()
    if not machines:
        st.warning("Aucune machine chargee : l'API est-elle demarree ?")
        return

    df = pd.DataFrame(machines)
    col1, col2 = st.columns(2)
    zones = col1.multiselect("Zone", sorted(df["zone"].dropna().unique()))
    crit_min = col2.slider("Criticite minimale", 1, 5, 1)

    filtre = df[df["criticite"] >= crit_min]
    if zones:
        filtre = filtre[filtre["zone"].isin(zones)]

    c1, c2 = st.columns(2)
    c1.metric("Machines affichees", len(filtre))
    c2.metric("Total", len(df))

    st.dataframe(filtre, width="stretch", hide_index=True)
    st.subheader("Repartition par zone")
    st.bar_chart(filtre["zone"].value_counts())


def page_impact():
    st.header("Impact : qui peut atteindre une ressource ?")
    cible = choisir_machine("Ressource critique", "impact_machine")
    depth = st.slider("Profondeur de recherche", 1, 6, 4, key="impact_depth")
    if cible and st.button("Analyser l'impact"):
        data = api_get(f"/impact/{cible}", depth=depth)
        if data:
            st.metric("Machines pouvant atteindre la cible", data["total"])
            if data["par_zone"]:
                st.bar_chart(pd.Series(data["par_zone"]))
            afficher_machines(data["machines"])


def page_blast():
    st.header("Blast radius : jusqu'ou l'attaquant peut aller ?")
    source = choisir_machine("Machine compromise", "blast_machine")
    depth = st.slider("Profondeur de recherche", 1, 6, 3, key="blast_depth")
    if source and st.button("Calculer le blast radius"):
        data = api_get(f"/blast-radius/{source}", depth=depth)
        if data:
            c1, c2 = st.columns(2)
            c1.metric("Machines atteignables", data["total"])
            c2.metric("Machines critiques (>= 4)", len(data["critiques"]))
            if data["par_zone"]:
                st.bar_chart(pd.Series(data["par_zone"]))
            st.subheader("Machines critiques atteintes")
            afficher_machines(data["critiques"])
            with st.expander("Toutes les machines atteignables"):
                afficher_machines(data["machines"])


def page_chemins():
    st.header("Chemins d'attaque depuis les machines exposees")
    cible = choisir_machine("Machine cible", "path_machine")
    c1, c2 = st.columns(2)
    max_depth = c1.slider("Profondeur maximale", 1, 8, 5)
    limit = c2.slider("Nombre maximal de chemins", 1, 50, 25)
    if cible and st.button("Chercher les chemins"):
        data = api_get(f"/path/{cible}", max_depth=max_depth, limit=limit)
        if not data:
            return
        if not data["chemins"]:
            st.info("Aucun chemin d'attaque trouve avec ces parametres.")
            return
        st.metric("Chemins trouves", data["total"])
        st.subheader("Chemin le plus court")
        st.write(" → ".join(data["plus_court"]["chemin"]))
        dessiner_chemins([c["chemin"] for c in data["chemins"]], cible)
        tableau = pd.DataFrame(
            {
                "chemin": [" → ".join(c["chemin"]) for c in data["chemins"]],
                "sauts": [c["sauts"] for c in data["chemins"]],
            }
        )
        st.dataframe(tableau, width="stretch", hide_index=True)


def page_scenarios():
    st.header("Scenarios de compromission")
    liste = api_get("/scenarios")
    if not liste:
        return
    choix = {f"{s['numero']} - {s['titre']}": s["numero"] for s in liste}
    label = st.selectbox("Scenario", list(choix))
    depth = st.slider("Profondeur de propagation", 1, 5, 3, key="sc_depth")

    if not st.button("Lancer la simulation"):
        return
    data = api_get(f"/scenario/{choix[label]}", depth=depth)
    if not data:
        return

    st.info(f"**{data['machine_compromise']}** : {data['description']}")
    if data["exposee_directement"]:
        st.warning("Cette machine est exposee directement a Internet.")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Score de risque", data["score_risque"])
    c2.metric("Machines atteignables", data["machines_atteignables"])
    c3.metric("Machines critiques", len(data["machines_critiques"]))
    c4.metric("Machines en amont", data["machines_amont"])

    st.subheader("Vulnerabilites de la machine")
    if data["vulnerabilites"]:
        st.dataframe(
            pd.DataFrame(data["vulnerabilites"]),
            width="stretch",
            hide_index=True,
        )
    else:
        st.write("Aucune vulnerabilite enregistree (propagation par acces reseau).")

    st.subheader("Chemins vers les ressources de criticite 5")
    chemins = data["chemins_vers_ressources_critiques"]
    if chemins:
        dessiner_chemins([c["chemin"] for c in chemins])
        st.dataframe(
            pd.DataFrame(
                {
                    "cible": [c["cible"] for c in chemins],
                    "chemin": [" → ".join(c["chemin"]) for c in chemins],
                    "sauts": [c["sauts"] for c in chemins],
                }
            ),
            width="stretch",
            hide_index=True,
        )
    else:
        st.write("Aucune ressource critique atteignable.")

    col_a, col_b = st.columns(2)
    with col_a:
        st.subheader("Services touches (reseau)")
        st.write(", ".join(data["services_touches"]) or "Aucun")
    with col_b:
        st.subheader("Services dependants (logique)")
        st.write(", ".join(data["services_dependants"]) or "Aucun")

    st.subheader("Repartition par zone")
    if data["par_zone"]:
        st.bar_chart(pd.Series(data["par_zone"]))

    with st.expander("Detail des scores"):
        st.write(f"Score reseau : {data['score_reseau']}")
        st.write(f"Score logique : {data['score_logique']}")
    with st.expander("Machines atteignables"):
        afficher_machines(data["machines"])


def page_comparaison():
    st.header("Comparaison des 5 scenarios")
    depth = st.slider("Profondeur de propagation", 1, 5, 3, key="cmp_depth")
    data = api_get("/comparaison", depth=depth)
    if not data:
        return
    df = pd.DataFrame(data)
    df["vecteur"] = df["vecteur"].apply(lambda v: ", ".join(v) if v else "-")

    st.dataframe(df, width="stretch", hide_index=True)
    st.subheader("Score de risque par scenario")
    st.bar_chart(df.set_index("titre")[["score_reseau", "score_logique"]])
    pire = df.iloc[0]
    st.error(f"Scenario le plus dangereux : {pire['titre']} (score {pire['score_risque']})")


# ---------------------------------------------------------------
# Navigation
# ---------------------------------------------------------------
PAGES = {
    "Inventaire": page_inventaire,
    "Impact": page_impact,
    "Blast radius": page_blast,
    "Chemins d'attaque": page_chemins,
    "Scenarios": page_scenarios,
    "Comparaison": page_comparaison,
}

st.title("Cyber Risk Map")
st.sidebar.title("Navigation")
page = st.sidebar.radio("Page", list(PAGES))
st.sidebar.caption(f"API : {API_URL}")
PAGES[page]()