"""Connexion Neo4j partagee par toute l'API."""
from neo4j import GraphDatabase

from app.config import settings

driver = GraphDatabase.driver(
    settings.neo4j_uri,
    auth=(settings.neo4j_user, settings.neo4j_password),
)


def run_query(query: str, params: dict | None = None) -> list[dict]:
    """Execute une requete Cypher et renvoie une liste de dictionnaires."""
    with driver.session(database=settings.neo4j_database) as session:
        return [record.data() for record in session.run(query, params or {})]


def close_driver() -> None:
    driver.close()
