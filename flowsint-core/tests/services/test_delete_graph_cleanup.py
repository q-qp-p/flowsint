"""Deleting a sketch or an investigation must remove its graph for good.

Once the Postgres row is gone nothing can reach the graph any more, so nodes
that are only soft-deleted would stay in Neo4j forever.
"""

from unittest.mock import MagicMock

import pytest

from flowsint_core.core.graph.service import GraphService
from flowsint_core.core.models import Investigation, Sketch
from flowsint_core.core.services import investigation_service, sketch_service
from flowsint_core.core.services.exceptions import DatabaseError, PermissionDeniedError
from flowsint_core.core.types import Role
from tests.core.graph.in_memory_graph_repository import InMemoryGraphRepository
from tests.factories import (
    InvestigationFactory,
    InvestigationUserRoleFactory,
    ProfileFactory,
    SketchFactory,
)


@pytest.fixture
def graph(monkeypatch):
    """Back the graph service of both services with one in-memory repository."""
    repo = InMemoryGraphRepository()

    def create(sketch_id, **_):
        return GraphService(sketch_id=sketch_id, repository=repo)

    monkeypatch.setattr(sketch_service, "create_graph_service", create)
    monkeypatch.setattr(investigation_service, "create_graph_service", create)
    return repo


def _seed(db_session, graph, role=Role.OWNER):
    """An investigation with two sketches of two linked nodes each, one of the
    nodes already soft-deleted, and a user with the given role on it."""
    for factory in (
        ProfileFactory,
        InvestigationFactory,
        InvestigationUserRoleFactory,
        SketchFactory,
    ):
        factory._meta.sqlalchemy_session = db_session
    user = ProfileFactory()
    investigation = InvestigationFactory(owner=user)
    InvestigationUserRoleFactory(user=user, investigation=investigation, roles=[role])
    sketches = [SketchFactory(investigation=investigation) for _ in range(2)]
    for sketch in sketches:
        sketch_id = str(sketch.id)
        a, b = (
            graph.create_node({"nodeType": "domain", "nodeLabel": label}, sketch_id)
            for label in ("a.com", "b.com")
        )
        graph.create_relationship_by_element_id(a, b, "RELATED_TO", sketch_id)
        graph.delete_nodes([b], sketch_id)
    return user, investigation, sketches


def _stored_in(graph):
    """Sketch ids of everything still stored, soft-deleted or not."""
    stored = [*graph._nodes.values(), *graph._edges.values()]
    return {item["sketch_id"] for item in stored}


def test_deleting_a_sketch_removes_only_its_graph(db_session, graph):
    user, _, (sketch, other) = _seed(db_session, graph)
    sketch_id = sketch.id

    sketch_service.create_sketch_service(db_session).delete(sketch_id, user.id)

    assert db_session.get(Sketch, sketch_id) is None
    assert _stored_in(graph) == {str(other.id)}


def test_deleting_an_investigation_removes_the_graph_of_every_sketch(db_session, graph):
    user, investigation, _ = _seed(db_session, graph)
    investigation_id = investigation.id

    investigation_service.create_investigation_service(db_session).delete(
        investigation_id, user.id
    )

    assert db_session.get(Investigation, investigation_id) is None
    assert _stored_in(graph) == set()


def test_sketch_survives_a_failed_cleanup_so_delete_can_be_retried(
    db_session, graph, monkeypatch
):
    user, _, (sketch, _) = _seed(db_session, graph)
    monkeypatch.setattr(
        graph, "delete_all_sketch_nodes", MagicMock(side_effect=RuntimeError("down"))
    )

    with pytest.raises(DatabaseError):
        sketch_service.create_sketch_service(db_session).delete(sketch.id, user.id)

    assert db_session.get(Sketch, sketch.id) is not None


def test_editor_cannot_delete_the_graph(db_session, graph):
    user, _, (sketch, other) = _seed(db_session, graph, role=Role.EDITOR)

    with pytest.raises(PermissionDeniedError):
        sketch_service.create_sketch_service(db_session).delete(sketch.id, user.id)

    assert _stored_in(graph) == {str(sketch.id), str(other.id)}
