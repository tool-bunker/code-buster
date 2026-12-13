//! Compatibility sort shared by style findings and review plans.
//! Equal keys must retain the historical permutation for deterministic reports.

pub(crate) fn dart_sort_indices(
    values: &mut [usize],
    compare: &impl Fn(usize, usize) -> std::cmp::Ordering,
) {
    if values.is_empty() {
        return;
    }
    dart_sort_range(values, 0, values.len() as isize - 1, compare);
}

fn dart_sort_range(
    values: &mut [usize],
    left: isize,
    right: isize,
    compare: &impl Fn(usize, usize) -> std::cmp::Ordering,
) {
    if right - left <= 32 {
        dart_insertion_sort(values, left, right, compare);
        return;
    }

    let pivots = select_dart_pivots(values, left, right, compare);
    let (mut less, mut great) = if compare(pivots.first, pivots.second).is_eq() {
        partition_equal_dart_pivots(values, left, right, pivots.first, compare)
    } else {
        partition_distinct_dart_pivots(values, left, right, pivots.first, pivots.second, compare)
    };

    values[left as usize] = values[(less - 1) as usize];
    values[(less - 1) as usize] = pivots.first;
    values[right as usize] = values[(great + 1) as usize];
    values[(great + 1) as usize] = pivots.second;
    dart_sort_range(values, left, less - 2, compare);
    dart_sort_range(values, great + 2, right, compare);
    if compare(pivots.first, pivots.second).is_eq() {
        return;
    }

    group_equal_dart_pivots(values, &mut less, &mut great, &pivots, compare);
    dart_sort_range(values, less, great, compare);
}

fn dart_insertion_sort(
    values: &mut [usize],
    left: isize,
    right: isize,
    compare: &impl Fn(usize, usize) -> std::cmp::Ordering,
) {
    for index in left + 1..=right {
        let element = values[index as usize];
        let mut target = index;
        while target > left && compare(values[(target - 1) as usize], element).is_gt() {
            values[target as usize] = values[(target - 1) as usize];
            target -= 1;
        }
        values[target as usize] = element;
    }
}

#[derive(Clone, Copy)]
struct DartPivots {
    first: usize,
    second: usize,
    outer_left: isize,
    outer_right: isize,
}

fn select_dart_pivots(
    values: &mut [usize],
    left: isize,
    right: isize,
    compare: &impl Fn(usize, usize) -> std::cmp::Ordering,
) -> DartPivots {
    let sixth = (right - left + 1) / 6;
    let index1 = left + sixth;
    let index5 = right - sixth;
    let index3 = (left + right) / 2;
    let index2 = index3 - sixth;
    let index4 = index3 + sixth;
    let mut element1 = values[index1 as usize];
    let mut element2 = values[index2 as usize];
    let mut element3 = values[index3 as usize];
    let mut element4 = values[index4 as usize];
    let mut element5 = values[index5 as usize];

    sort_dart_pair(&mut element1, &mut element2, compare);
    sort_dart_pair(&mut element4, &mut element5, compare);
    sort_dart_pair(&mut element1, &mut element3, compare);
    sort_dart_pair(&mut element2, &mut element3, compare);
    sort_dart_pair(&mut element1, &mut element4, compare);
    sort_dart_pair(&mut element3, &mut element4, compare);
    sort_dart_pair(&mut element2, &mut element5, compare);
    sort_dart_pair(&mut element2, &mut element3, compare);
    sort_dart_pair(&mut element4, &mut element5, compare);

    values[index1 as usize] = element1;
    values[index3 as usize] = element3;
    values[index5 as usize] = element5;
    values[index2 as usize] = values[left as usize];
    values[index4 as usize] = values[right as usize];
    DartPivots {
        first: element2,
        second: element4,
        outer_left: index1,
        outer_right: index5,
    }
}

fn sort_dart_pair(
    left: &mut usize,
    right: &mut usize,
    compare: &impl Fn(usize, usize) -> std::cmp::Ordering,
) {
    if compare(*left, *right).is_gt() {
        std::mem::swap(left, right);
    }
}

fn partition_equal_dart_pivots(
    values: &mut [usize],
    left: isize,
    right: isize,
    pivot: usize,
    compare: &impl Fn(usize, usize) -> std::cmp::Ordering,
) -> (isize, isize) {
    let mut less = left + 1;
    let mut great = right - 1;
    let mut index = less;
    while index <= great {
        let element = values[index as usize];
        let order = compare(element, pivot);
        if order.is_lt() {
            move_before_dart_pivot(values, index, element, &mut less);
        } else if order.is_gt() {
            move_after_equal_dart_pivot(
                values, index, element, &mut less, &mut great, pivot, compare,
            );
        }
        index += 1;
    }
    (less, great)
}

fn partition_distinct_dart_pivots(
    values: &mut [usize],
    left: isize,
    right: isize,
    pivot1: usize,
    pivot2: usize,
    compare: &impl Fn(usize, usize) -> std::cmp::Ordering,
) -> (isize, isize) {
    let mut less = left + 1;
    let mut great = right - 1;
    let mut index = less;
    while index <= great {
        let element = values[index as usize];
        if compare(element, pivot1).is_lt() {
            move_before_dart_pivot(values, index, element, &mut less);
        } else if compare(element, pivot2).is_gt() {
            move_after_distinct_dart_pivot(
                values,
                index,
                element,
                &mut less,
                &mut great,
                (pivot1, pivot2),
                compare,
            );
        }
        index += 1;
    }
    (less, great)
}

fn move_before_dart_pivot(values: &mut [usize], index: isize, element: usize, less: &mut isize) {
    if index != *less {
        values[index as usize] = values[*less as usize];
        values[*less as usize] = element;
    }
    *less += 1;
}

fn move_after_equal_dart_pivot(
    values: &mut [usize],
    index: isize,
    element: usize,
    less: &mut isize,
    great: &mut isize,
    pivot: usize,
    compare: &impl Fn(usize, usize) -> std::cmp::Ordering,
) {
    loop {
        let order = compare(values[*great as usize], pivot);
        if order.is_gt() {
            *great -= 1;
            continue;
        }
        if order.is_lt() {
            values[index as usize] = values[*less as usize];
            values[*less as usize] = values[*great as usize];
            *less += 1;
        } else {
            values[index as usize] = values[*great as usize];
        }
        values[*great as usize] = element;
        *great -= 1;
        break;
    }
}

fn move_after_distinct_dart_pivot(
    values: &mut [usize],
    index: isize,
    element: usize,
    less: &mut isize,
    great: &mut isize,
    pivots: (usize, usize),
    compare: &impl Fn(usize, usize) -> std::cmp::Ordering,
) {
    loop {
        let order = compare(values[*great as usize], pivots.1);
        if order.is_gt() {
            *great -= 1;
            if *great < index {
                break;
            }
            continue;
        }
        if compare(values[*great as usize], pivots.0).is_lt() {
            values[index as usize] = values[*less as usize];
            values[*less as usize] = values[*great as usize];
            *less += 1;
        } else {
            values[index as usize] = values[*great as usize];
        }
        values[*great as usize] = element;
        *great -= 1;
        break;
    }
}

fn group_equal_dart_pivots(
    values: &mut [usize],
    less: &mut isize,
    great: &mut isize,
    pivots: &DartPivots,
    compare: &impl Fn(usize, usize) -> std::cmp::Ordering,
) {
    if *less >= pivots.outer_left || *great <= pivots.outer_right {
        return;
    }
    while compare(values[*less as usize], pivots.first).is_eq() {
        *less += 1;
    }
    while compare(values[*great as usize], pivots.second).is_eq() {
        *great -= 1;
    }
    let mut index = *less;
    while index <= *great {
        let element = values[index as usize];
        if compare(element, pivots.first).is_eq() {
            move_before_dart_pivot(values, index, element, less);
        } else if compare(element, pivots.second).is_eq() {
            group_second_dart_pivot(values, index, element, less, great, pivots, compare);
        }
        index += 1;
    }
}

fn group_second_dart_pivot(
    values: &mut [usize],
    index: isize,
    element: usize,
    less: &mut isize,
    great: &mut isize,
    pivots: &DartPivots,
    compare: &impl Fn(usize, usize) -> std::cmp::Ordering,
) {
    loop {
        let order = compare(values[*great as usize], pivots.second);
        if order.is_eq() {
            *great -= 1;
            if *great < index {
                break;
            }
            continue;
        }
        if compare(values[*great as usize], pivots.first).is_lt() {
            values[index as usize] = values[*less as usize];
            values[*less as usize] = values[*great as usize];
            *less += 1;
        } else {
            values[index as usize] = values[*great as usize];
        }
        values[*great as usize] = element;
        *great -= 1;
        break;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dart_sort_preserves_and_orders_large_duplicate_sets() {
        for length in [0usize, 1, 33, 34, 64, 97] {
            let keys = (0..length)
                .map(|index| (index * 17 + index / 3) % 7)
                .collect::<Vec<_>>();
            let mut order = (0..length).rev().collect::<Vec<_>>();

            dart_sort_indices(&mut order, &|left, right| keys[left].cmp(&keys[right]));

            assert!(order.windows(2).all(|pair| keys[pair[0]] <= keys[pair[1]]));
            let mut preserved = order;
            preserved.sort_unstable();
            assert_eq!(preserved, (0..length).collect::<Vec<_>>());
        }

        let mut equal = (0..64).rev().collect::<Vec<_>>();
        dart_sort_indices(&mut equal, &|_, _| std::cmp::Ordering::Equal);
        equal.sort_unstable();
        assert_eq!(equal, (0..64).collect::<Vec<_>>());
    }
}
