//! Assignment of findings to ground-truth entries.

/// Match rows to columns one to one, where `cost[row][column]` is the cost of an allowed pair.
/// The result has as many pairs as possible and, among those, the smallest total cost. It holds
/// the column of each row.
///
/// Every round adds one pair along the cheapest augmenting path (Bellman-Ford).
pub fn assign(cost: &[Vec<Option<u32>>], columns: usize) -> Vec<Option<usize>> {
    let rows = cost.len();
    let mut column_of: Vec<Option<usize>> = vec![None; rows];
    let mut row_of: Vec<Option<usize>> = vec![None; columns];
    loop {
        let mut row_dist: Vec<Option<i64>> = column_of
            .iter()
            .map(|c| c.is_none().then_some(0))
            .collect();
        let mut dist: Vec<Option<i64>> = vec![None; columns];
        let mut via = vec![0; columns];
        for _ in 0..=rows {
            let mut changed = false;
            for row in 0..rows {
                let Some(base) = row_dist[row] else { continue };
                for column in 0..columns {
                    let Some(weight) = cost[row][column] else { continue };
                    let next = base + i64::from(weight);
                    if column_of[row] == Some(column) || dist[column].is_some_and(|d| d <= next) {
                        continue;
                    }
                    dist[column] = Some(next);
                    via[column] = row;
                    changed = true;
                    // Going on from a taken column means giving up its pair.
                    if let Some(owner) = row_of[column] {
                        row_dist[owner] = cost[owner][column].map(|w| next - i64::from(w));
                    }
                }
            }
            if !changed {
                break;
            }
        }
        let end = (0..columns)
            .filter(|&c| row_of[c].is_none() && dist[c].is_some())
            .min_by_key(|&c| dist[c]);
        let Some(mut column) = end else {
            return column_of;
        };
        loop {
            let row = via[column];
            let previous = column_of[row].replace(column);
            row_of[column] = Some(row);
            match previous {
                Some(p) => column = p,
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::assign;

    /// The number of pairs and their total cost.
    fn size(cost: &[Vec<Option<u32>>], result: &[Option<usize>]) -> (usize, u32) {
        result
            .iter()
            .enumerate()
            .filter_map(|(r, c)| c.map(|c| cost[r][c].unwrap()))
            .fold((0, 0), |(n, sum), w| (n + 1, sum + w))
    }

    fn best(cost: &[Vec<Option<u32>>], row: usize, used: &mut Vec<bool>) -> (usize, u32) {
        if row == cost.len() {
            return (0, 0);
        }
        let mut result = best(cost, row + 1, used);
        for column in 0..used.len() {
            if let (Some(w), false) = (cost[row][column], used[column]) {
                used[column] = true;
                let (n, sum) = best(cost, row + 1, used);
                used[column] = false;
                if (n + 1 > result.0) || (n + 1 == result.0 && sum + w < result.1) {
                    result = (n + 1, sum + w);
                }
            }
        }
        result
    }

    #[test]
    fn takes_more_pairs_over_a_nearer_one() {
        // Taking the nearest column for row 0 would leave row 1 without one.
        let cost = vec![vec![Some(0), Some(3)], vec![Some(1), None]];
        assert_eq!(assign(&cost, 2), [Some(1), Some(0)]);
    }

    #[test]
    fn takes_the_smallest_total_among_equal_counts() {
        let cost = vec![vec![Some(1), Some(2)], vec![Some(1), Some(5)]];
        assert_eq!(assign(&cost, 2), [Some(1), Some(0)]);
    }

    #[test]
    fn handles_empty_sides() {
        assert!(assign(&[], 3).is_empty());
        assert_eq!(assign(&[vec![], vec![]], 0), [None, None]);
    }

    #[test]
    fn agrees_with_exhaustive_search() {
        let mut seed = 7u64;
        let mut next = |bound: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) % bound
        };
        for _ in 0..3000 {
            let (rows, columns) = (next(5) as usize, next(6) as usize);
            let cost: Vec<Vec<Option<u32>>> = (0..rows)
                .map(|_| {
                    (0..columns)
                        .map(|_| (next(3) > 0).then(|| next(6) as u32))
                        .collect()
                })
                .collect();
            let result = assign(&cost, columns);
            let mut used = vec![false; columns];
            let columns_taken: std::collections::HashSet<_> = result.iter().flatten().collect();
            assert_eq!(columns_taken.len(), result.iter().flatten().count());
            assert_eq!(size(&cost, &result), best(&cost, 0, &mut used), "{cost:?}");
        }
    }
}
