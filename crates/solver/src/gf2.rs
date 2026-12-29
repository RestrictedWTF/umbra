use common::{DebugError, Result};
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Gf2LinearSolution {
    pub consistent: bool,
    pub rank: usize,
    pub num_vars: usize,
    pub num_equations: usize,
    pub nullity: usize,
    pub solution: Option<Vec<u8>>,
    pub nullspace_basis: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Gf2LfsrResult {
    pub linear_complexity: usize,
    pub connection_poly_coeffs: Vec<u8>,
    pub taps: Vec<usize>,
    pub predictions: Vec<u8>,
}

fn get_bit(row: &[u64], idx: usize) -> u8 {
    ((row[idx >> 6] >> (idx & 63)) & 1) as u8
}

fn xor_row(dst: &mut [u64], src: &[u64]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

pub fn solve_linear_gf2(
    matrix: &[Vec<u8>],
    rhs: &[u8],
    include_nullspace: bool,
    max_basis: usize,
) -> Result<Gf2LinearSolution> {
    if matrix.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "matrix must not be empty".to_string(),
        });
    }
    if matrix.len() != rhs.len() {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "matrix row count ({}) does not match rhs length ({})",
                matrix.len(),
                rhs.len()
            ),
        });
    }
    let num_vars = matrix[0].len();
    if num_vars == 0 {
        return Err(DebugError::InvalidParameter {
            message: "matrix columns (num_vars) must be > 0".to_string(),
        });
    }
    let num_equations = matrix.len();
    let words = (num_vars + 1).div_ceil(64);
    let mut rows = vec![vec![0u64; words]; num_equations];

    for (r_idx, row) in matrix.iter().enumerate() {
        if row.len() != num_vars {
            return Err(DebugError::InvalidParameter {
                message: format!("row {r_idx} has length {} (expected {num_vars})", row.len()),
            });
        }
        for (c_idx, &val) in row.iter().enumerate() {
            if val > 1 {
                return Err(DebugError::InvalidParameter {
                    message: format!("GF(2) matrix entries must be 0 or 1 (got {val})"),
                });
            }
            if val == 1 {
                rows[r_idx][c_idx >> 6] |= 1u64 << (c_idx & 63);
            }
        }
        let b = rhs[r_idx];
        if b > 1 {
            return Err(DebugError::InvalidParameter {
                message: format!("GF(2) rhs entries must be 0 or 1 (got {b})"),
            });
        }
        if b == 1 {
            rows[r_idx][num_vars >> 6] |= 1u64 << (num_vars & 63);
        }
    }

    let mut pivot_row = 0usize;
    let mut pivot_cols = Vec::with_capacity(num_vars.min(num_equations));
    let mut col_to_pivot_row = vec![None; num_vars];

    for (col, row_for_col) in col_to_pivot_row.iter_mut().enumerate() {
        if pivot_row >= num_equations {
            break;
        }
        let found = (pivot_row..num_equations).find(|&r| get_bit(&rows[r], col) == 1);
        let Some(p_idx) = found else {
            continue;
        };
        if p_idx != pivot_row {
            rows.swap(p_idx, pivot_row);
        }
        let pivot_snapshot = rows[pivot_row].clone();
        for (r, row) in rows.iter_mut().enumerate() {
            if r != pivot_row && get_bit(row, col) == 1 {
                xor_row(row, &pivot_snapshot);
            }
        }
        pivot_cols.push(col);
        *row_for_col = Some(pivot_row);
        pivot_row += 1;
    }

    let rank = pivot_cols.len();
    let nullity = num_vars - rank;

    for row in rows.iter().skip(rank) {
        if get_bit(row, num_vars) == 1 {
            return Ok(Gf2LinearSolution {
                consistent: false,
                rank,
                num_vars,
                num_equations,
                nullity,
                solution: None,
                nullspace_basis: Vec::new(),
            });
        }
    }

    let mut sol = vec![0u8; num_vars];
    for (p_row, &p_col) in pivot_cols.iter().enumerate() {
        sol[p_col] = get_bit(&rows[p_row], num_vars);
    }

    let mut nullspace_basis = Vec::new();
    if include_nullspace && max_basis > 0 {
        for (free_col, slot) in col_to_pivot_row.iter().enumerate() {
            if slot.is_some() {
                continue;
            }
            if nullspace_basis.len() >= max_basis {
                break;
            }
            let mut basis_vec = vec![0u8; num_vars];
            basis_vec[free_col] = 1;
            for (p_row, &p_col) in pivot_cols.iter().enumerate() {
                if get_bit(&rows[p_row], free_col) == 1 {
                    basis_vec[p_col] = 1;
                }
            }
            nullspace_basis.push(basis_vec);
        }
    }

    Ok(Gf2LinearSolution {
        consistent: true,
        rank,
        num_vars,
        num_equations,
        nullity,
        solution: Some(sol),
        nullspace_basis,
    })
}

pub fn berlekamp_massey_gf2(bits: &[u8], predict_count: usize) -> Result<Gf2LfsrResult> {
    if bits.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "outputs bit sequence must not be empty".to_string(),
        });
    }
    for &b in bits {
        if b > 1 {
            return Err(DebugError::InvalidParameter {
                message: format!("GF(2) bit sequence entries must be 0 or 1 (got {b})"),
            });
        }
    }
    let n = bits.len();
    let mut c = vec![0u8; n + 1];
    let mut b = vec![0u8; n + 1];
    c[0] = 1;
    b[0] = 1;
    let mut l = 0usize;
    let mut m = 1usize;

    for i in 0..n {
        let mut d = bits[i];
        for j in 1..=l {
            d ^= c[j] & bits[i - j];
        }
        d &= 1;
        if d == 0 {
            m += 1;
        } else {
            let t = c.clone();
            for j in m..=n {
                c[j] ^= b[j - m];
            }
            if 2 * l <= i {
                l = i + 1 - l;
                b = t;
                m = 1;
            } else {
                m += 1;
            }
        }
    }

    let coeffs = c[..=l].to_vec();
    let taps: Vec<usize> = (1..=l).filter(|&k| coeffs[k] == 1).collect();

    let mut history = bits.to_vec();
    let mut predictions = Vec::with_capacity(predict_count);
    for _ in 0..predict_count {
        let mut next_bit = 0u8;
        let len = history.len();
        for &tap in &taps {
            if tap <= len {
                next_bit ^= history[len - tap];
            }
        }
        next_bit &= 1;
        history.push(next_bit);
        predictions.push(next_bit);
    }

    Ok(Gf2LfsrResult {
        linear_complexity: l,
        connection_poly_coeffs: coeffs,
        taps,
        predictions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_gf2(matrix: &[Vec<u8>], rhs: &[u8], x: &[u8]) {
        for (row, &b) in matrix.iter().zip(rhs.iter()) {
            let dot: u8 = row
                .iter()
                .zip(x.iter())
                .fold(0, |acc, (&a, &v)| acc ^ (a & v));
            assert_eq!(dot, b);
        }
    }

    #[test]
    fn gf2_full_rank_system() {
        let a = vec![vec![1, 1, 0], vec![0, 1, 1], vec![1, 0, 0]];
        let b = vec![1, 0, 1];
        let res = solve_linear_gf2(&a, &b, true, 16).unwrap();
        assert!(res.consistent);
        assert_eq!(res.rank, 3);
        assert_eq!(res.nullity, 0);
        let sol = res.solution.unwrap();
        assert_eq!(sol, vec![1, 0, 0]);
        assert!(res.nullspace_basis.is_empty());
    }

    #[test]
    fn gf2_rank_deficient_with_nullspace_and_wide_columns() {
        let mut row1 = vec![0u8; 80];
        let mut row2 = vec![0u8; 80];
        row1[0] = 1;
        row1[65] = 1;
        row1[79] = 1;
        row2[1] = 1;
        row2[65] = 1;
        let a = vec![row1, row2];
        let b = vec![1, 1];
        let res = solve_linear_gf2(&a, &b, true, 10).unwrap();
        assert!(res.consistent);
        assert_eq!(res.rank, 2);
        assert_eq!(res.nullity, 78);
        assert_eq!(res.nullspace_basis.len(), 10);
        let sol = res.solution.unwrap();
        verify_gf2(&a, &b, &sol);
        for kvec in &res.nullspace_basis {
            let combined: Vec<u8> = sol.iter().zip(kvec.iter()).map(|(&s, &k)| s ^ k).collect();
            verify_gf2(&a, &b, &combined);
        }
    }

    #[test]
    fn gf2_inconsistent_system() {
        let a = vec![vec![1, 0], vec![0, 1], vec![1, 1]];
        let b = vec![1, 1, 1];
        let res = solve_linear_gf2(&a, &b, true, 8).unwrap();
        assert!(!res.consistent);
        assert_eq!(res.rank, 2);
        assert!(res.solution.is_none());
    }

    #[test]
    fn gf2_berlekamp_massey_recovers_degree_4_lfsr() {
        let mut bits = vec![1u8, 0, 0, 0];
        for _ in 0..16 {
            let n = bits.len();
            let next = bits[n - 1] ^ bits[n - 4];
            bits.push(next);
        }
        let prefix = &bits[..12];
        let res = berlekamp_massey_gf2(prefix, 8).unwrap();
        assert_eq!(res.linear_complexity, 4);
        assert_eq!(res.taps, vec![1, 4]);
        assert_eq!(res.connection_poly_coeffs, vec![1, 1, 0, 0, 1]);
        assert_eq!(res.predictions, bits[12..20].to_vec());
    }
}
