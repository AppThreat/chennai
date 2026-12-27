//! A layered layout of a directed graph: cycles are broken, nodes are put in layers along the
//! edges, the nodes of a layer are ordered so that few edges cross, and then placed. The same
//! input gives the same places. Nothing recurses, and the work is bounded.

/// The most points that long edges may add. An edge past that is drawn straight.
const MOST_WAYPOINTS: usize = 4_000;
/// The sweeps that order the layers, and those that place their nodes.
const ORDERINGS: usize = 6;

/// Where everything went.
#[derive(Debug, Default, PartialEq)]
pub struct Layout {
    /// The top left corner of each node.
    pub at: Vec<[f32; 2]>,
    /// For each edge, the points that it passes between its ends.
    pub bends: Vec<Vec<[f32; 2]>>,
    pub size: [f32; 2],
    /// Whether edges go down the layers; otherwise they go to the right.
    pub down: bool,
}

/// What to lay out.
pub struct Input<'a> {
    pub nodes: usize,
    /// From and to, as places in the nodes.
    pub edges: &'a [(usize, usize)],
    /// The size that every node has.
    pub node: [f32; 2],
    /// Between nodes of a layer, and between layers.
    pub gap: [f32; 2],
    /// The width of the place that shows the graph, divided by its height.
    pub aspect: f32,
}

/// Which edges go against the others, so that without them there is no cycle. A depth-first
/// search over the nodes in their order, without recursion.
fn backward(nodes: usize, edges: &[(usize, usize)]) -> Vec<bool> {
    let mut out: Vec<Vec<usize>> = vec![Vec::new(); nodes];
    for (i, &(from, to)) in edges.iter().enumerate() {
        if from != to {
            out[from].push(i);
        }
    }
    let mut back = vec![false; edges.len()];
    // 0: not seen, 1: on the path, 2: done.
    let mut state = vec![0u8; nodes];
    // Nodes that nothing leads to are the starts, so that a source stays at the start.
    let mut entered = vec![false; nodes];
    edges.iter().filter(|(a, b)| a != b).for_each(|&(_, to)| entered[to] = true);
    let starts = (0..nodes).filter(|&n| !entered[n]).chain(0..nodes);
    let mut stack: Vec<(usize, usize)> = Vec::new();
    for start in starts {
        if state[start] != 0 {
            continue;
        }
        state[start] = 1;
        stack.push((start, 0));
        while let Some((node, next)) = stack.last_mut() {
            let node = *node;
            let Some(&edge) = out[node].get(*next) else {
                state[node] = 2;
                stack.pop();
                continue;
            };
            *next += 1;
            let to = edges[edge].1;
            match state[to] {
                0 => {
                    state[to] = 1;
                    stack.push((to, 0));
                }
                1 => back[edge] = true,
                _ => {}
            }
        }
    }
    back
}

/// The layer of each node: after all that leads to it. A node that nothing leads to is put just
/// before the first that it leads to.
fn ranks(nodes: usize, down: &[(usize, usize)]) -> Vec<usize> {
    let mut out: Vec<Vec<usize>> = vec![Vec::new(); nodes];
    let mut waiting = vec![0usize; nodes];
    for &(from, to) in down {
        out[from].push(to);
        waiting[to] += 1;
    }
    let mut rank = vec![0usize; nodes];
    let mut order: Vec<usize> = (0..nodes).filter(|&n| waiting[n] == 0).collect();
    let mut at = 0;
    while at < order.len() {
        let node = order[at];
        at += 1;
        for &to in &out[node] {
            rank[to] = rank[to].max(rank[node] + 1);
            waiting[to] -= 1;
            if waiting[to] == 0 {
                order.push(to);
            }
        }
    }
    let mut led = vec![false; nodes];
    down.iter().for_each(|&(_, to)| led[to] = true);
    for &node in order.iter().rev() {
        if !led[node]
            && let Some(first) = out[node].iter().map(|&to| rank[to]).min()
        {
            rank[node] = first - 1;
        }
    }
    rank
}

/// The edges between neighbouring layers that cross, for the order in `at`.
fn crossings(layers: &[Vec<usize>], next: &[Vec<usize>], at: &[usize]) -> u64 {
    let mut total = 0;
    let mut tree: Vec<u64> = Vec::new();
    let mut ends: Vec<usize> = Vec::new();
    for pair in layers.windows(2) {
        // A tree of counts over the places of the lower layer.
        tree.clear();
        tree.resize(pair[1].len() + 1, 0);
        let mut seen = 0;
        for &node in &pair[0] {
            ends.clear();
            ends.extend(next[node].iter().map(|&to| at[to]));
            ends.sort_unstable();
            for &end in &ends {
                let mut i = end + 1;
                let mut not_after = 0;
                while i > 0 {
                    not_after += tree[i];
                    i &= i - 1;
                }
                total += seen - not_after;
            }
            for &end in &ends {
                let mut i = end + 1;
                while i < tree.len() {
                    tree[i] += 1;
                    i = (i | (i - 1)) + 1;
                }
                seen += 1;
            }
        }
    }
    total
}

/// Order each layer by where the neighbours of its nodes are, down and up in turn, and keep the
/// order with the fewest crossings.
fn order(layers: &mut Vec<Vec<usize>>, next: &[Vec<usize>], previous: &[Vec<usize>]) {
    let mut at = vec![0usize; next.len()];
    let place = |layers: &[Vec<usize>], at: &mut [usize]| {
        layers.iter().for_each(|l| l.iter().enumerate().for_each(|(i, &n)| at[n] = i));
    };
    place(layers, &mut at);
    let mut best = (crossings(layers, next, &at), layers.clone());
    for sweep in 0..ORDERINGS {
        if best.0 == 0 {
            break;
        }
        let down = sweep % 2 == 0;
        let neighbours = if down { previous } else { next };
        for step in 1..layers.len() {
            let layer = if down { step } else { layers.len() - 1 - step };
            let mut keyed: Vec<(f32, usize)> = layers[layer]
                .iter()
                .map(|&node| {
                    let near = &neighbours[node];
                    let middle = match near.len() {
                        // A node without neighbours on that side stays where it is.
                        0 => at[node] as f32,
                        n => near.iter().map(|&o| at[o] as f32).sum::<f32>() / n as f32,
                    };
                    (middle, node)
                })
                .collect();
            keyed.sort_by(|a, b| a.0.total_cmp(&b.0));
            layers[layer] = keyed.into_iter().map(|(_, node)| node).collect();
            layers[layer].iter().enumerate().for_each(|(i, &n)| at[n] = i);
        }
        let now = crossings(layers, next, &at);
        if now < best.0 {
            best = (now, layers.clone());
        }
    }
    *layers = best.1;
}

pub fn layered(input: &Input) -> Layout {
    let Input { nodes, edges, node, gap, aspect } = *input;
    if nodes == 0 {
        return Layout { bends: vec![Vec::new(); edges.len()], ..Layout::default() };
    }
    let back = backward(nodes, edges);
    let down: Vec<(usize, usize)> = edges
        .iter()
        .zip(&back)
        .filter(|((a, b), _)| a != b)
        .map(|(&(a, b), &back)| if back { (b, a) } else { (a, b) })
        .collect();
    let mut rank = ranks(nodes, &down);
    // Long edges get a point in every layer that they pass, so that they are ordered like nodes.
    let mut next: Vec<Vec<usize>> = vec![Vec::new(); nodes];
    let mut chains: Vec<Vec<usize>> = vec![Vec::new(); edges.len()];
    for (i, &(a, b)) in edges.iter().enumerate() {
        if a == b {
            continue;
        }
        let (from, to) = if back[i] { (b, a) } else { (a, b) };
        let passed = rank[to] - rank[from] - 1;
        let mut last = from;
        if passed > 0 && next.len() - nodes + passed <= MOST_WAYPOINTS {
            for step in 1..=passed {
                let point = next.len();
                next.push(Vec::new());
                rank.push(rank[from] + step);
                next[last].push(point);
                chains[i].push(point);
                last = point;
            }
        }
        // An edge past the limit is not considered for the order.
        if rank[to] == rank[last] + 1 {
            next[last].push(to);
        }
    }
    let total = next.len();
    let mut previous: Vec<Vec<usize>> = vec![Vec::new(); total];
    for (from, list) in next.iter().enumerate() {
        list.iter().for_each(|&to| previous[to].push(from));
    }
    let depth = rank.iter().copied().max().unwrap_or(0) + 1;
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); depth];
    (0..total).for_each(|n| layers[rank[n]].push(n));
    order(&mut layers, &next, &previous);

    // Down the layers or to the right, whichever shows the whole graph larger.
    let widest = layers.iter().map(|l| l.iter().filter(|&&n| n < nodes).count()).max().unwrap_or(1) as f32;
    let scale = |down: bool| {
        let (across, along) = if down { (0, 1) } else { (1, 0) };
        let mut size = [0.0; 2];
        size[across] = widest * (node[across] + gap[0]);
        size[along] = depth as f32 * (node[along] + gap[1]);
        (aspect / size[0]).min(1.0 / size[1])
    };
    let vertical = scale(true) >= scale(false);
    let (across, along) = if vertical { (0, 1) } else { (1, 0) };

    // Across a layer the nodes are packed and the layer is centred, so that no room is left
    // empty between them.
    let width = |n: usize| if n < nodes { node[across] } else { 0.0 };
    let mut middle = vec![0.0f32; total];
    for layer in &layers {
        let mut end = -gap[0];
        for &n in layer {
            middle[n] = end + gap[0] + width(n) / 2.0;
            end = middle[n] + width(n) / 2.0;
        }
        layer.iter().for_each(|&n| middle[n] -= end / 2.0);
    }
    let low = (0..total).map(|n| middle[n] - width(n) / 2.0).fold(f32::MAX, f32::min);
    let high = (0..total).map(|n| middle[n] + width(n) / 2.0).fold(f32::MIN, f32::max);
    let step = node[along] + gap[1];
    let point = |n: usize, inset: f32| {
        let mut p = [0.0; 2];
        p[across] = middle[n] - low + inset;
        p[along] = rank[n] as f32 * step;
        p
    };
    let at = (0..nodes).map(|n| point(n, -node[across] / 2.0)).collect();
    let bends = chains
        .iter()
        .enumerate()
        .map(|(i, chain)| {
            let mut points: Vec<[f32; 2]> = chain
                .iter()
                .map(|&n| {
                    let mut p = point(n, 0.0);
                    p[along] += node[along] / 2.0;
                    p
                })
                .collect();
            if back[i] {
                points.reverse();
            }
            points
        })
        .collect();
    let mut size = [0.0; 2];
    size[across] = high - low;
    size[along] = depth as f32 * step - gap[1];
    Layout { at, bends, size, down: vertical }
}

/// As [`layered`], with each part that no edge connects to the others laid out by itself, and
/// the parts beside and below each other, the largest first. For a picture of the whole.
pub fn packed(input: &Input) -> Layout {
    let Input { nodes, edges, node, gap, aspect } = *input;
    let mut part: Vec<usize> = (0..nodes).collect();
    fn root(part: &mut [usize], mut n: usize) -> usize {
        while part[n] != n {
            part[n] = part[part[n]];
            n = part[n];
        }
        n
    }
    for &(a, b) in edges {
        let (a, b) = (root(&mut part, a), root(&mut part, b));
        part[a.max(b)] = a.min(b);
    }
    // The place of each node in its part, and the edges of the part with their places in all.
    let mut parts: Vec<(Vec<usize>, Vec<usize>)> = vec![Default::default(); nodes];
    let mut within = vec![0; nodes];
    for (n, within) in within.iter_mut().enumerate() {
        let of = root(&mut part, n);
        *within = parts[of].0.len();
        parts[of].0.push(n);
    }
    for (i, &(a, _)) in edges.iter().enumerate() {
        parts[root(&mut part, a)].1.push(i);
    }
    let mut laid: Vec<_> = parts
        .into_iter()
        .filter(|(members, _)| !members.is_empty())
        .map(|(members, own)| {
            let edges: Vec<_> = own.iter().map(|&i| (within[edges[i].0], within[edges[i].1])).collect();
            (layered(&Input { nodes: members.len(), edges: &edges, node, gap, aspect }), members, own)
        })
        .collect();
    // The order of parts of one height is that of their first nodes.
    laid.sort_by(|a, b| b.0.size[1].total_cmp(&a.0.size[1]));
    let apart = gap[0].max(gap[1]);
    let area: f32 = laid.iter().map(|(l, ..)| (l.size[0] + apart) * (l.size[1] + apart)).sum();
    let widest = laid.iter().map(|(l, ..)| l.size[0]).fold((area * aspect).sqrt(), f32::max);
    let mut whole = Layout { at: vec![[0.0; 2]; nodes], bends: vec![Vec::new(); edges.len()], ..Layout::default() };
    let (mut x, mut y, mut row) = (0.0, 0.0, 0.0f32);
    for (l, members, own) in laid {
        if x > 0.0 && x + l.size[0] > widest {
            (x, y, row) = (0.0, y + row + apart, 0.0);
        }
        let moved = |[a, b]: [f32; 2]| [a + x, b + y];
        members.iter().zip(l.at).for_each(|(&n, at)| whole.at[n] = moved(at));
        own.iter().zip(l.bends).for_each(|(&i, bends)| whole.bends[i] = bends.into_iter().map(moved).collect());
        whole.size = [whole.size[0].max(x + l.size[0]), whole.size[1].max(y + l.size[1])];
        x += l.size[0] + apart;
        row = row.max(l.size[1]);
    }
    whole
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lay(nodes: usize, edges: &[(usize, usize)]) -> Layout {
        layered(&Input { nodes, edges, node: [200.0, 50.0], gap: [20.0, 60.0], aspect: 1.5 })
    }

    /// The layer of a node, from where it was put.
    fn layer(l: &Layout, n: usize) -> i32 {
        let (along, step) = if l.down { (1, 110.0) } else { (0, 260.0) };
        (l.at[n][along] / step).round() as i32
    }

    fn overlaps(l: &Layout) -> usize {
        let apart = |a: [f32; 2], b: [f32; 2]| (a[0] - b[0]).abs() >= 199.9 || (a[1] - b[1]).abs() >= 49.9;
        let n = l.at.len();
        (0..n).flat_map(|i| (i + 1..n).map(move |j| (i, j))).filter(|&(i, j)| !apart(l.at[i], l.at[j])).count()
    }

    #[test]
    fn edges_lead_from_one_layer_to_a_later_one_and_nothing_overlaps() {
        let edges = [(0, 1), (0, 2), (1, 3), (2, 3), (3, 4), (0, 4), (5, 3)];
        let l = lay(6, &edges);
        for (a, b) in edges {
            assert!(layer(&l, a) < layer(&l, b), "{a} to {b}");
        }
        assert_eq!(overlaps(&l), 0);
        // The long edge from the first to the last passes the layers between them.
        assert_eq!(l.bends[5].len(), 2);
        // A node that only leads to a late one is put just before it.
        assert_eq!(layer(&l, 5), layer(&l, 3) - 1);
        assert_eq!(l, lay(6, &edges), "the same input gives the same places");
    }

    #[test]
    fn crossings_are_undone_and_a_cycle_keeps_its_direction() {
        // Given in an order that crosses every edge.
        let l = lay(6, &[(0, 5), (1, 4), (2, 3)]);
        let across = usize::from(!l.down);
        let order = |a: usize, b: usize| l.at[a][across].total_cmp(&l.at[b][across]);
        assert_eq!(order(0, 1), order(5, 4));
        assert_eq!(order(1, 2), order(4, 3));
        let cycle = lay(3, &[(0, 1), (1, 2), (2, 0), (1, 1)]);
        assert!(layer(&cycle, 0) < layer(&cycle, 1) && layer(&cycle, 1) < layer(&cycle, 2));
        assert_eq!(overlaps(&cycle), 0);
    }

    #[test]
    fn a_chain_as_deep_as_the_largest_graph_does_not_overflow_the_stack() {
        let n = 50_000;
        let edges: Vec<(usize, usize)> = (1..n).map(|i| (i - 1, i)).collect();
        let l = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || lay(n, &edges))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(l.at.len(), n);
        assert_eq!(layer(&l, n - 1), n as i32 - 1);
    }

    #[test]
    fn long_edges_add_a_bounded_number_of_points() {
        let n = 2_000;
        let mut edges: Vec<(usize, usize)> = (1..n).map(|i| (i - 1, i)).collect();
        edges.extend((2..n).map(|i| (0, i)));
        let l = lay(n, &edges);
        assert!(l.bends.iter().map(Vec::len).sum::<usize>() <= MOST_WAYPOINTS);
    }

    #[test]
    fn parts_are_packed_without_overlaps() {
        // Forty nodes that nothing connects, two chains, and a node that leads to itself.
        let edges = [(1, 40), (40, 7), (3, 2), (5, 5), (1, 7)];
        let l = packed(&Input { nodes: 41, edges: &edges, node: [200.0, 50.0], gap: [20.0, 60.0], aspect: 1.5 });
        assert_eq!(overlaps(&l), 0);
        assert_eq!(l.bends.iter().map(Vec::len).collect::<Vec<_>>(), [0, 0, 0, 0, 1]);
        let ratio = l.size[0] / l.size[1];
        assert!((0.5..4.0).contains(&ratio), "{:?}", l.size);
        assert_eq!(packed(&Input { nodes: 0, edges: &[], node: [1.0; 2], gap: [1.0; 2], aspect: 1.0 }), Layout::default());
    }
}
