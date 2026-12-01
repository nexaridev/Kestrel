"""Compact layered layout; long chains fold into adjacent diagram bands."""
from collections import defaultdict, deque


def layout_blocks(graph, width=320, height=180):
    ids = [block['id'] for block in graph['blocks']]
    successors = defaultdict(list)
    for edge in graph['edges']:
        if edge['source'] != edge['target']:
            successors[edge['source']].append(edge['target'])
    ranks = {}
    for root in ids:
        if root in ranks:
            continue
        ranks[root] = max(ranks.values(), default=-1) + 1
        queue = deque([root])
        while queue:
            node = queue.popleft()
            for target in successors[node]:
                if target not in ranks:
                    ranks[target] = ranks[node] + 1
                    queue.append(target)
    layers = defaultdict(list)
    for node in ids:
        layers[ranks[node]].append(node)
    # Keep forks side by side; fold long paths into another band of four rows.
    band_width = max((len(nodes) for nodes in layers.values()), default=1)
    positions = {}
    for rank, nodes in layers.items():
        band, row = divmod(rank, 4)
        for column, node in enumerate(nodes):
            positions[node] = ((band * (band_width + 1) + column) * (width + 80), row * (height + 90))
    return positions
