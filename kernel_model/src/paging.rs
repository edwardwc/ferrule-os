use crate::{validate_user_mapping, USER_VA_MAX};

const PAGE_SIZE: usize = 4096;
pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_HUGE: u64 = 1 << 7;
pub const PTE_NX: u64 = 1 << 63;

pub const PHYS_MASK: u64 = 0x000F_FFFF_FFFF_F000;
pub const TABLE_SHIFTS: [u32; 3] = [39, 30, 21];

/// Check the entire window for collisions and count each missing intermediate table once.
/// An existing mapping of the same physical page can be remapped by its capability holder.
pub fn mapping_table_frames(
    root: u64,
    base: u64,
    pages: usize,
    phys: Option<u64>,
    read_entry: impl Fn(u64, usize) -> u64,
) -> Result<usize, i64> {
    if pages == 0 || pages > 1024 {
        return Err(-22);
    }
    validate_user_mapping(base, false, false).map_err(|_| -22i64)?;
    if base + (pages * PAGE_SIZE) as u64 > USER_VA_MAX {
        return Err(-22);
    }
    let mut needed = 0;
    for page in 0..pages {
        let offset = (page * PAGE_SIZE) as u64;
        let va = base + offset;
        let mut table = root;
        for shift in TABLE_SHIFTS {
            if table != 0 {
                let entry = read_entry(table, ((va >> shift) & 511) as usize);
                table = if entry & PTE_PRESENT == 0 {
                    0
                } else if entry & (PTE_USER | PTE_HUGE) == PTE_USER {
                    entry & PHYS_MASK
                } else {
                    return Err(-17);
                };
            }
            if table == 0 && (page == 0 || va & ((1 << shift) - 1) == 0) {
                needed += 1;
            }
        }
        if table != 0 {
            let pte = read_entry(table, ((va >> 12) & 511) as usize);
            if pte & PTE_PRESENT != 0
                && (pte & PTE_USER == 0
                    || phys.and_then(|pa| pa.checked_add(offset)) != Some(pte & PHYS_MASK))
            {
                return Err(-17);
            }
        }
    }
    Ok(needed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::USER_VA_MIN;

    #[test]
    fn missing_tables_count_each_crossed_boundary_once() {
        let empty = |_, _| 0;
        assert_eq!(
            mapping_table_frames(4096, USER_VA_MIN, 256, None, empty),
            Ok(3)
        );
        for (shift, count) in [(21, 4), (30, 5), (39, 6)] {
            let boundary = if shift == 21 {
                USER_VA_MIN + (1 << 21)
            } else {
                1u64 << shift
            };
            assert_eq!(
                mapping_table_frames(4096, boundary - 4096, 2, None, empty),
                Ok(count)
            );
        }
        assert!(mapping_table_frames(4096, USER_VA_MAX - 4096, 2, None, empty).is_err());
    }

    #[test]
    fn only_matching_user_frames_can_be_remapped() {
        let root = 4096;
        let va = USER_VA_MIN;
        let phys = 0x800000;
        // Three existing tables; the second leaf already maps the second frame.
        let read_entry = |table, index| match (table, index) {
            (0x4000, 1) => (phys + 4096) | PTE_PRESENT | PTE_USER,
            (0x4000, _) => 0,
            _ => (table + 4096) | PTE_PRESENT | PTE_USER,
        };
        assert_eq!(
            mapping_table_frames(root, va, 2, Some(phys), read_entry),
            Ok(0)
        );
        assert!(mapping_table_frames(root, va, 2, None, read_entry).is_err());
        assert!(mapping_table_frames(root, va, 2, Some(phys + 4096), read_entry).is_err());
        assert!(mapping_table_frames(root, va, 1, None, |_, _| PTE_PRESENT).is_err());
    }
}
