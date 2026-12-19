"""The record of which syntax nodes an analysis processed: a node under
processed ones that is neither visited nor skipped is a gap."""
from dataclasses import dataclass, field

from command_inspector.core.coverage import Coverage, describe, grouped


@dataclass(eq=False)
class Node:
    kind: str
    children: list = field(default_factory=list)


def tree():
    leaf_a, leaf_b, inner = Node("word"), Node("word"), Node("word")
    nested = Node("group", [inner])
    root = Node("root", [leaf_a, nested, leaf_b])
    return root, leaf_a, nested, inner, leaf_b


def gaps(coverage, root):
    return coverage.gaps(root, lambda n: n.children, lambda n: n.kind != "root")


def test_nodes_neither_visited_nor_skipped_are_gaps_in_source_order():
    root, leaf_a, nested, inner, leaf_b = tree()
    coverage = Coverage()
    coverage.visit(root)
    assert gaps(coverage, root) == [leaf_a, nested, leaf_b]


def test_below_a_gap_nothing_more_is_listed():
    root, leaf_a, nested, inner, leaf_b = tree()
    coverage = Coverage()
    coverage.visit(leaf_a)
    coverage.visit(leaf_b)
    assert gaps(coverage, root) == [nested]


def test_a_visited_node_has_its_children_checked():
    root, leaf_a, nested, inner, leaf_b = tree()
    coverage = Coverage()
    for node in (leaf_a, nested, leaf_b):
        coverage.visit(node)
    assert gaps(coverage, root) == [inner]


def test_a_skipped_node_and_all_below_it_are_not_gaps():
    root, leaf_a, nested, inner, leaf_b = tree()
    coverage = Coverage()
    coverage.visit(leaf_a)
    coverage.skip([nested, None, leaf_b])
    assert gaps(coverage, root) == []
    assert not coverage.visited(nested)


def test_nodes_are_known_by_the_key_given():
    coverage = Coverage(key=lambda n: n.kind)
    coverage.visit(Node("word"))
    assert coverage.visited(Node("word")) and not coverage.visited(Node("group"))


def test_gaps_are_grouped_by_construct_in_order_of_appearance():
    a, b, c = Node("word"), Node("group"), Node("word")
    assert grouped([a, b, c], lambda n: n.kind) == [("word", [a, c]), ("group", [b])]


def test_a_description_counts_the_rest():
    assert describe("Python Subscript", "at line 4", 3) == "Python Subscript at line 4 (and 2 more)"
    assert describe("bash Word", "", 1) == "bash Word"
