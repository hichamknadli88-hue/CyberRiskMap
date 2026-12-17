"""Corrections de donnees a lancer UNE fois apres infrastructure.cypher.

Depuis la racine du projet :
    python -m scripts.fix_data
"""
from neo4j import GraphDatabase

from app.config import settings

driver = GraphDatabase.driver(
    settings.neo4j_uri,
    auth=(settings.neo4j_user, settings.neo4j_password),
)

REQUETES = [
    # 1. Dependances vers la sauvegarde (resilience)
    """
    UNWIND [['SVC-MYSQL','SVC-BACKUP'], ['SVC-AD','SVC-BACKUP'], ['SVC-FILE','SVC-BACKUP']] AS d
    MATCH (a:Service {id:d[0]}), (b:Service {id:d[1]})
    MERGE (a)-[:DEPEND_DE]->(b)
    """,
    # 2. Vecteur initial de WEB-01
    """
    MERGE (v:Vulnerabilite {cve:'FICTIF-WEB-001'})
      ON CREATE SET v.nom = 'Injection de commandes (application web)', v.cvss = 9.0
    WITH v
    MATCH (m:Machine {hostname:'WEB-01'})
    MERGE (m)-[:A_VULN]->(v)
    """,
    # 3. Vecteur initial de BACKUP-01
    """
    MERGE (v:Vulnerabilite {cve:'FICTIF-BCK-001'})
      ON CREATE SET v.nom = 'Identifiants exposes sur le serveur de sauvegarde', v.cvss = 8.0
    WITH v
    MATCH (m:Machine {hostname:'BACKUP-01'})
    MERGE (m)-[:A_VULN]->(v)
    """,
    # 4. ADMIN-PC-02 : on retire BlueKeep (Windows 10 non concerne)
    """
    MATCH (:Machine {hostname:'ADMIN-PC-02'})-[r:A_VULN]->(:Vulnerabilite {cve:'CVE-2019-0708'})
    DELETE r
    """,
    # 5. ADMIN-PC-02 : vecteur = hameconnage / malware
    """
    MERGE (v:Vulnerabilite {cve:'FICTIF-ADM-001'})
      ON CREATE SET v.nom = 'Hameconnage / malware sur le poste administrateur', v.cvss = 8.5
    WITH v
    MATCH (m:Machine {hostname:'ADMIN-PC-02'})
    MERGE (m)-[:A_VULN]->(v)
    """,
    # 6. PC-01 : poste ancien, coherent avec BlueKeep
    """
    MATCH (m:Machine {hostname:'PC-01'}) SET m.os = 'Windows 7'
    """,
]

with driver.session(database=settings.neo4j_database) as session:
    nb = session.run("MATCH (m:Machine) RETURN count(m) AS n").single()["n"]
    if nb == 0:
        print("Le graphe est vide : lance d'abord infrastructure.cypher dans Neo4j Browser.")
        driver.close()
        raise SystemExit(1)

    for i, q in enumerate(REQUETES, start=1):
        session.run(q).consume()
        print(f"Requete {i}/{len(REQUETES)} OK")

    print("\nVulnerabilites par machine :")
    rows = session.run(
        """
        MATCH (m:Machine)-[:A_VULN]->(v)
        RETURN m.hostname AS machine, v.cve AS cve, v.cvss AS cvss
        ORDER BY machine
        """
    )
    for r in rows:
        print(f"  {r['machine']:<12} {r['cve']:<16} {r['cvss']}")

driver.close()