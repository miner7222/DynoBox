use std::fs::File;
use std::io::Read;
use std::path::Path;

use dynobox_core::bytes::{u32_le, u64_le};
use dynobox_core::error::{DynoError, Result};
use dynobox_xml::PartitionRecord;

use crate::metadata::*;

const HEADER_SCAN_SIZE: usize = 64 * 1024;

fn truncated(what: &str) -> DynoError {
    DynoError::Tool(format!("{what} truncated"))
}

fn read_header_region(path: &Path) -> Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; HEADER_SCAN_SIZE];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

fn find_geometry_offset(data: &[u8]) -> Result<usize> {
    for &offset in &[0x1000, 0x2000, 0] {
        if data.len() >= offset + 52 {
            let magic = u32_le(data, offset).ok_or_else(|| truncated("super geometry"))?;
            if magic == LP_METADATA_GEOMETRY_MAGIC {
                return Ok(offset);
            }
        }
    }

    let header_offset = find_header_offset(data)?;
    let magic_bytes = LP_METADATA_GEOMETRY_MAGIC.to_le_bytes();
    if let Some(pos) = data[..header_offset]
        .windows(4)
        .rposition(|w| w == magic_bytes)
    {
        return Ok(pos);
    }

    Err(DynoError::Tool(
        "LP metadata geometry not found in super chunk".into(),
    ))
}

fn find_header_offset(data: &[u8]) -> Result<usize> {
    let magic_bytes = LP_METADATA_HEADER_MAGIC.to_le_bytes();
    if let Some(pos) = data.windows(4).position(|w| w == magic_bytes) {
        return Ok(pos);
    }
    Err(DynoError::Tool(
        "LP metadata header not found in super chunk".into(),
    ))
}

fn parse_geometry(data: &[u8]) -> Result<SuperGeometry> {
    let offset = find_geometry_offset(data)?;
    if data.len() < offset + 52 {
        return Err(DynoError::Tool(
            "Super chunk too small to contain geometry".into(),
        ));
    }

    let magic = u32_le(data, offset).ok_or_else(|| truncated("super geometry"))?;
    if magic != LP_METADATA_GEOMETRY_MAGIC {
        return Err(DynoError::Tool("Invalid super geometry magic".into()));
    }

    let metadata_max_size = u32_le(data, offset + 40).ok_or_else(|| truncated("super geometry"))?;
    let metadata_slot_count =
        u32_le(data, offset + 44).ok_or_else(|| truncated("super geometry"))?;
    let logical_block_size =
        u32_le(data, offset + 48).ok_or_else(|| truncated("super geometry"))?;

    Ok(SuperGeometry {
        metadata_max_size,
        metadata_slot_count,
        logical_block_size,
    })
}

struct TableDescriptor {
    offset: usize,
    num_entries: usize,
    entry_size: usize,
}

fn parse_table_descriptor(data: &[u8], start_offset: usize) -> Result<TableDescriptor> {
    let offset = u32_le(data, start_offset)
        .ok_or_else(|| truncated("LP metadata table descriptor"))? as usize;
    let num_entries = u32_le(data, start_offset + 4)
        .ok_or_else(|| truncated("LP metadata table descriptor"))? as usize;
    let entry_size = u32_le(data, start_offset + 8)
        .ok_or_else(|| truncated("LP metadata table descriptor"))? as usize;

    Ok(TableDescriptor {
        offset,
        num_entries,
        entry_size,
    })
}

/// Ensure the `[offset..offset + num_entries * entry_size]` window
/// implied by `descriptor` fits inside `data.len()`, **and** that
/// `entry_size` is at least `min_entry_size` so the per-field
/// slice reads inside the iteration loops can't panic on an
/// attacker-supplied undersized entry. Returns a typed
/// `DynoError::Tool` instead of letting a downstream slice panic
/// on a truncated or hostile super image.
fn validate_table_range(
    label: &str,
    table_offset: usize,
    descriptor: &TableDescriptor,
    min_entry_size: usize,
    data_len: usize,
) -> Result<()> {
    if descriptor.num_entries > 0 && descriptor.entry_size < min_entry_size {
        return Err(DynoError::Tool(format!(
            "{label} table entry_size = {} but parser requires at least {min_entry_size} bytes per entry",
            descriptor.entry_size
        )));
    }
    let table_bytes = descriptor
        .num_entries
        .checked_mul(descriptor.entry_size)
        .ok_or_else(|| {
            DynoError::Tool(format!(
                "{label} table: num_entries * entry_size overflows usize"
            ))
        })?;
    let end = table_offset
        .checked_add(descriptor.offset)
        .and_then(|x| x.checked_add(table_bytes))
        .ok_or_else(|| DynoError::Tool(format!("{label} table: end offset overflows usize")))?;
    if end > data_len {
        return Err(DynoError::Tool(format!(
            "{label} table extends past metadata blob (need {end} bytes, have {data_len})"
        )));
    }
    Ok(())
}

fn decode_c_string(raw: &[u8]) -> String {
    let null_pos = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..null_pos]).into_owned()
}

fn read_metadata_region(path: &Path) -> Result<Vec<u8>> {
    let header_data = read_header_region(path)?;
    let header_offset = find_header_offset(&header_data).unwrap_or(0);

    const DEFAULT_METADATA_SPAN: usize = 4 * 1024 * 1024;
    let required_bytes = match parse_geometry(&header_data) {
        // `metadata_max_size * metadata_slot_count` is u32 * u32 and would
        // overflow (panic in debug, wrap in release) on a malformed geometry.
        // Compute in u64 with checked arithmetic and fall back to the default
        // span when the result is implausible.
        Ok(geom) => (geom.metadata_max_size as u64)
            .checked_mul(geom.metadata_slot_count as u64)
            .and_then(|span| span.checked_add(header_offset as u64))
            .and_then(|total| usize::try_from(total).ok())
            .unwrap_or(DEFAULT_METADATA_SPAN),
        Err(_) => DEFAULT_METADATA_SPAN,
    };

    if header_data.len() >= required_bytes {
        return Ok(header_data);
    }

    let mut file = File::open(path)?;
    // A malformed geometry can yield a `required_bytes` that is huge yet still
    // fits in `usize` (e.g. multi-GiB). Never allocate more than the file
    // actually holds, and clamp to a sane upper bound so a corrupt super image
    // can't drive a giant allocation before the parse fails downstream.
    const MAX_METADATA_SPAN: usize = 64 * 1024 * 1024;
    let file_len = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
    let to_read = required_bytes.min(file_len).min(MAX_METADATA_SPAN);
    let mut buf = vec![0u8; to_read];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

/// `(header_flags, block_devices, groups, partitions)` from one LP metadata slot.
type ParsedMetadata = (
    u32,
    Vec<SuperBlockDevice>,
    Vec<SuperGroup>,
    Vec<SuperPartition>,
);

fn parse_metadata(path: &Path) -> Result<ParsedMetadata> {
    let data = read_metadata_region(path)?;
    let header_offset = find_header_offset(&data)?;

    // A malformed / attacker-crafted super image can ship a header
    // that claims `header_size + descriptor offsets` extending past
    // the on-disk blob, which would panic deep in the slice
    // unpacks below. Validate the header window + every table
    // range up-front so we error cleanly instead.
    if data.len() < header_offset + 132 {
        return Err(DynoError::Tool(format!(
            "Metadata blob is {} bytes; need at least {} for the LP header",
            data.len(),
            header_offset + 132
        )));
    }

    let magic = u32_le(&data, header_offset).ok_or_else(|| truncated("LP metadata header"))?;
    if magic != LP_METADATA_HEADER_MAGIC {
        return Err(DynoError::Tool("Invalid LP metadata header magic".into()));
    }

    let header_size =
        u32_le(&data, header_offset + 8).ok_or_else(|| truncated("LP metadata header"))? as usize;

    let partitions_desc = parse_table_descriptor(&data, header_offset + 80)?;
    let extents_desc = parse_table_descriptor(&data, header_offset + 92)?;
    let groups_desc = parse_table_descriptor(&data, header_offset + 104)?;
    let block_devices_desc = parse_table_descriptor(&data, header_offset + 116)?;

    let header_flags = if header_size >= 132 {
        u32_le(&data, header_offset + 128).ok_or_else(|| truncated("LP metadata header"))?
    } else {
        0
    };

    let table_offset = header_offset
        .checked_add(header_size)
        .ok_or_else(|| DynoError::Tool("header_offset + header_size overflows usize".into()))?;
    // Per-table minimum entry sizes match the field offsets the
    // loops below dereference (see `extents` etc.). An entry_size
    // smaller than this would let an attacker straddle the next
    // entry / unrelated trailing bytes through the slice reads.
    validate_table_range("partitions", table_offset, &partitions_desc, 52, data.len())?;
    validate_table_range("extents", table_offset, &extents_desc, 24, data.len())?;
    validate_table_range("groups", table_offset, &groups_desc, 48, data.len())?;
    validate_table_range(
        "block_devices",
        table_offset,
        &block_devices_desc,
        60,
        data.len(),
    )?;

    let mut extents = Vec::with_capacity(extents_desc.num_entries);
    for i in 0..extents_desc.num_entries {
        let entry_offset = table_offset + extents_desc.offset + i * extents_desc.entry_size;
        let num_sectors =
            u64_le(&data, entry_offset).ok_or_else(|| truncated("LP metadata extent entry"))?;
        let target_type =
            u32_le(&data, entry_offset + 8).ok_or_else(|| truncated("LP metadata extent entry"))?;
        let target_data = u64_le(&data, entry_offset + 12)
            .ok_or_else(|| truncated("LP metadata extent entry"))?;
        let target_source = u32_le(&data, entry_offset + 20)
            .ok_or_else(|| truncated("LP metadata extent entry"))?;

        extents.push(SuperExtent {
            num_sectors,
            target_type,
            target_data,
            target_source,
        });
    }

    let mut groups = Vec::with_capacity(groups_desc.num_entries);
    for i in 0..groups_desc.num_entries {
        let entry_offset = table_offset + groups_desc.offset + i * groups_desc.entry_size;
        let name = decode_c_string(&data[entry_offset..entry_offset + 36]);
        let maximum_size =
            u64_le(&data, entry_offset + 40).ok_or_else(|| truncated("LP metadata group entry"))?;

        groups.push(SuperGroup { name, maximum_size });
    }

    let mut block_devices = Vec::with_capacity(block_devices_desc.num_entries);
    for i in 0..block_devices_desc.num_entries {
        let entry_offset =
            table_offset + block_devices_desc.offset + i * block_devices_desc.entry_size;
        let size = u64_le(&data, entry_offset + 16)
            .ok_or_else(|| truncated("LP metadata block device entry"))?;
        let name = decode_c_string(&data[entry_offset + 24..entry_offset + 60]);

        block_devices.push(SuperBlockDevice { name, size });
    }

    let mut partitions = Vec::with_capacity(partitions_desc.num_entries);
    for i in 0..partitions_desc.num_entries {
        let entry_offset = table_offset + partitions_desc.offset + i * partitions_desc.entry_size;
        let name = decode_c_string(&data[entry_offset..entry_offset + 36]);
        let attributes = u32_le(&data, entry_offset + 36)
            .ok_or_else(|| truncated("LP metadata partition entry"))?;
        let first_extent_index = u32_le(&data, entry_offset + 40)
            .ok_or_else(|| truncated("LP metadata partition entry"))?
            as usize;
        let num_extents = u32_le(&data, entry_offset + 44)
            .ok_or_else(|| truncated("LP metadata partition entry"))?
            as usize;
        let group_index = u32_le(&data, entry_offset + 48)
            .ok_or_else(|| truncated("LP metadata partition entry"))?
            as usize;

        let group_name = if group_index < groups.len() {
            groups[group_index].name.clone()
        } else {
            "default".to_string()
        };

        let extent_end = first_extent_index.checked_add(num_extents).ok_or_else(|| {
            DynoError::Tool(format!("Partition {} extent range overflows usize", name))
        })?;
        if extent_end > extents.len() {
            return Err(DynoError::Tool(format!(
                "Partition {} extent range {}..{} exceeds extent table length {}",
                name,
                first_extent_index,
                extent_end,
                extents.len()
            )));
        }
        let partition_extents = extents[first_extent_index..extent_end].to_vec();

        partitions.push(SuperPartition {
            name,
            attributes,
            group_name,
            extents: partition_extents,
        });
    }

    Ok((header_flags, block_devices, groups, partitions))
}

fn dedupe_super_records(records: &[PartitionRecord]) -> Vec<PartitionRecord> {
    let mut unique = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for record in records {
        let key = (
            record.filename.trim().to_lowercase(),
            record
                .start_sector
                .clone()
                .unwrap_or_else(|| "0".to_string())
                .parse::<u64>()
                .unwrap_or(0),
            record
                .num_sectors
                .clone()
                .unwrap_or_else(|| "0".to_string())
                .parse::<u64>()
                .unwrap_or(0),
            record
                .sector_size_bytes
                .clone()
                .unwrap_or_else(|| "512".to_string())
                .parse::<u64>()
                .unwrap_or(LP_SECTOR_SIZE),
        );
        if seen.insert(key) {
            unique.push(record.clone());
        }
    }
    unique
}

pub fn parse_full_super_image(super_path: &Path) -> Result<SuperLayout> {
    let actual_size_bytes = std::fs::metadata(super_path)?.len();

    let geometry = parse_geometry(&read_header_region(super_path)?)?;
    let (header_flags, block_devices, groups, partitions) = parse_metadata(super_path)?;

    let chunk = SuperChunk {
        filename: super_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string(),
        path: super_path.to_path_buf(),
        start_sector: 0,
        num_sectors: actual_size_bytes / LP_SECTOR_SIZE,
        sector_size_bytes: LP_SECTOR_SIZE,
        start_byte: 0,
        size_bytes: actual_size_bytes,
        relative_start_byte: 0,
    };

    Ok(SuperLayout {
        geometry,
        header_flags,
        block_devices,
        groups,
        partitions,
        chunks: vec![chunk],
    })
}

/// Order the `<program label="super">` records by flash offset, drop the
/// file-less ones, and remove exact duplicates. Shared by the strict and
/// repack-oriented layout parsers.
fn ordered_usable_super_records(super_records: &[PartitionRecord]) -> Result<Vec<PartitionRecord>> {
    if super_records.is_empty() {
        return Err(DynoError::MissingFile(
            "super partition records not found in rawprogram XML".into(),
        ));
    }

    let mut ordered = super_records.to_vec();
    ordered.sort_by_key(|r| {
        r.start_sector
            .clone()
            .unwrap_or_else(|| "0".to_string())
            .parse::<u64>()
            .unwrap_or(0)
    });

    let usable: Vec<_> = ordered
        .into_iter()
        .filter(|r| !r.filename.is_empty())
        .collect();
    if usable.is_empty() {
        return Err(DynoError::MissingFile(
            "no usable super chunks were found".into(),
        ));
    }

    Ok(dedupe_super_records(&usable))
}

pub fn parse_super_layout(
    super_records: &[PartitionRecord],
    image_dir: &Path,
) -> Result<SuperLayout> {
    let usable = ordered_usable_super_records(super_records)?;

    // Drop records whose file is not physically present on disk. Lenovo OEM
    // images ship a sparse whole-super placeholder (e.g. `super.img`,
    // sparse="true") in rawprogram0.xml alongside the real split chunks
    // (`super_N.img`) declared in rawprogram_unsparse0.xml; only the split
    // chunks actually exist.
    let usable: Vec<_> = usable
        .into_iter()
        .filter(|r| image_dir.join(&r.filename).exists())
        .collect();
    if usable.is_empty() {
        return Err(DynoError::MissingFile(
            "no super chunk files were found on disk".into(),
        ));
    }

    let first_sector_size_bytes = usable[0]
        .sector_size_bytes
        .clone()
        .unwrap_or_else(|| "512".to_string())
        .parse::<u64>()
        .unwrap_or(LP_SECTOR_SIZE);
    let first_start_byte = usable[0]
        .start_sector
        .clone()
        .unwrap_or_else(|| "0".to_string())
        .parse::<u64>()
        .unwrap_or(0)
        * first_sector_size_bytes;

    let mut chunks = Vec::new();
    for record in usable {
        let chunk_path = image_dir.join(&record.filename);
        if !chunk_path.exists() {
            return Err(DynoError::MissingFile(format!(
                "missing super chunk: {}",
                chunk_path.display()
            )));
        }

        let start_sector = record
            .start_sector
            .clone()
            .unwrap_or_else(|| "0".to_string())
            .parse::<u64>()
            .unwrap_or(0);
        let num_sectors = record
            .num_sectors
            .clone()
            .unwrap_or_else(|| "0".to_string())
            .parse::<u64>()
            .unwrap_or(0);
        let sector_size_bytes = record
            .sector_size_bytes
            .clone()
            .unwrap_or_else(|| "512".to_string())
            .parse::<u64>()
            .unwrap_or(LP_SECTOR_SIZE);

        // Sector counts and sizes come from the XML; a hostile or corrupt
        // catalog must not overflow these u64 products.
        let start_byte = start_sector.checked_mul(sector_size_bytes).ok_or_else(|| {
            DynoError::Tool(format!(
                "super chunk start offset overflow for {}",
                chunk_path.display()
            ))
        })?;
        let size_bytes = num_sectors.checked_mul(sector_size_bytes).ok_or_else(|| {
            DynoError::Tool(format!(
                "super chunk size overflow for {}",
                chunk_path.display()
            ))
        })?;
        let actual_size_bytes = std::fs::metadata(&chunk_path)?.len();

        if actual_size_bytes != size_bytes {
            return Err(DynoError::Tool(format!(
                "super chunk size mismatch for {}: expected {} bytes from XML, found {}",
                chunk_path.display(),
                size_bytes,
                actual_size_bytes
            )));
        }

        chunks.push(SuperChunk {
            filename: record.filename.clone(),
            path: chunk_path,
            start_sector,
            num_sectors,
            sector_size_bytes,
            start_byte,
            size_bytes: actual_size_bytes,
            relative_start_byte: start_byte - first_start_byte,
        });
    }

    let first_chunk_path = &chunks[0].path;
    let geometry = parse_geometry(&read_header_region(first_chunk_path)?)?;
    let (header_flags, block_devices, groups, partitions) = parse_metadata(first_chunk_path)?;

    Ok(SuperLayout {
        geometry,
        header_flags,
        block_devices,
        groups,
        partitions,
        chunks,
    })
}

/// Basename of the super chunk [`parse_super_layout_for_repack`] would read as
/// its metadata source, searching `dirs` in order and reusing the parser's own
/// ordering rules. Repack rebuilds the data chunks from partition images, so
/// only this single metadata chunk has to be staged next to the XMLs.
pub fn repack_metadata_chunk_filename(
    super_records: &[PartitionRecord],
    dirs: &[&Path],
) -> Result<Option<String>> {
    let usable = ordered_usable_super_records(super_records)?;
    Ok(usable
        .into_iter()
        .find(|record| dirs.iter().any(|dir| dir.join(&record.filename).is_file()))
        .map(|record| record.filename))
}

/// Parse the layout a repack needs: geometry + partition metadata (read from
/// the first flash chunk) and that chunk's flash placement.
///
/// Repack takes the partition payloads from standalone `<partition>.img`
/// files, so the remaining `<program>` records do not have to exist on disk
/// or match their declared sizes. Unlike [`parse_super_layout`] this parser
/// therefore validates only the first (metadata-bearing) chunk: some OEM
/// images declare the split chunks under the logical partition names
/// themselves, and after an OTA resizes a partition the image directory holds
/// the patched standalone image under that name — the strict size check would
/// abort a perfectly repackable set.
pub fn parse_super_layout_for_repack(
    super_records: &[PartitionRecord],
    image_dir: &Path,
) -> Result<SuperLayout> {
    let usable = ordered_usable_super_records(super_records)?;

    let Some(record) = usable
        .into_iter()
        .find(|r| image_dir.join(&r.filename).exists())
    else {
        return Err(DynoError::MissingFile(
            "no super chunk files were found on disk".into(),
        ));
    };

    let chunk_path = image_dir.join(&record.filename);
    let start_sector = record
        .start_sector
        .clone()
        .unwrap_or_else(|| "0".to_string())
        .parse::<u64>()
        .unwrap_or(0);
    let num_sectors = record
        .num_sectors
        .clone()
        .unwrap_or_else(|| "0".to_string())
        .parse::<u64>()
        .unwrap_or(0);
    let sector_size_bytes = record
        .sector_size_bytes
        .clone()
        .unwrap_or_else(|| "512".to_string())
        .parse::<u64>()
        .unwrap_or(LP_SECTOR_SIZE);
    let start_byte = start_sector.checked_mul(sector_size_bytes).ok_or_else(|| {
        DynoError::Tool(format!(
            "super chunk start offset overflow for {}",
            chunk_path.display()
        ))
    })?;
    let actual_size_bytes = std::fs::metadata(&chunk_path)?.len();

    let geometry = parse_geometry(&read_header_region(&chunk_path)?)?;
    let (header_flags, block_devices, groups, partitions) = parse_metadata(&chunk_path)?;

    Ok(SuperLayout {
        geometry,
        header_flags,
        block_devices,
        groups,
        partitions,
        chunks: vec![SuperChunk {
            filename: record.filename.clone(),
            path: chunk_path,
            start_sector,
            num_sectors,
            sector_size_bytes,
            start_byte,
            size_bytes: actual_size_bytes,
            relative_start_byte: 0,
        }],
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn parse_full_super_image_survives_mutated_input() {
        let seed = crate::serialize_metadata(&SuperLayout {
            geometry: SuperGeometry {
                metadata_max_size: 4096,
                metadata_slot_count: 2,
                logical_block_size: 4096,
            },
            header_flags: 0,
            block_devices: vec![SuperBlockDevice {
                name: "super".to_string(),
                size: 4096 * 1024,
            }],
            groups: vec![SuperGroup {
                name: "default".to_string(),
                maximum_size: 4096 * 1024,
            }],
            partitions: vec![SuperPartition {
                name: "system_a".to_string(),
                attributes: 1,
                group_name: "default".to_string(),
                extents: vec![SuperExtent {
                    num_sectors: 16,
                    target_type: LP_TARGET_TYPE_LINEAR,
                    target_data: 2048,
                    target_source: 0,
                }],
            }],
            chunks: Vec::new(),
        })
        .unwrap();
        let temp = tempdir().unwrap();
        let path = temp.path().join("super.img");
        fs::write(&path, &seed).unwrap();
        assert!(parse_full_super_image(&path).is_ok());
        dynobox_core::testutil::for_each_mutation(&seed, 0x5E9E, 1500, |bytes| {
            fs::write(&path, bytes).unwrap();
            let _ = parse_full_super_image(&path);
        });
    }

    #[test]
    fn parse_metadata_rejects_partition_extent_range_out_of_bounds() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("super_1.img");
        fs::write(&path, malformed_metadata_with_bad_extent_range()).unwrap();

        assert!(parse_metadata(&path).is_err());
    }

    fn malformed_metadata_with_bad_extent_range() -> Vec<u8> {
        let geometry_offset = 0x1000usize;
        let header_offset = 0x3000usize;
        let header_size = 128usize;
        let table_offset = header_offset + header_size;
        let mut data = vec![0u8; 0x4000];

        write_u32(&mut data, geometry_offset, LP_METADATA_GEOMETRY_MAGIC);
        write_u32(&mut data, geometry_offset + 40, 4096);
        write_u32(&mut data, geometry_offset + 44, 1);
        write_u32(&mut data, geometry_offset + 48, 4096);

        write_u32(&mut data, header_offset, LP_METADATA_HEADER_MAGIC);
        write_u32(&mut data, header_offset + 8, header_size as u32);
        write_table_desc(&mut data, header_offset + 80, 0, 1, 52);
        write_table_desc(&mut data, header_offset + 92, 52, 0, 24);
        write_table_desc(&mut data, header_offset + 104, 52, 1, 48);
        write_table_desc(&mut data, header_offset + 116, 100, 1, 64);

        write_c_string(&mut data, table_offset, 36, "system_a");
        write_u32(&mut data, table_offset + 40, 1);
        write_u32(&mut data, table_offset + 44, 1);
        write_u32(&mut data, table_offset + 48, 0);

        write_c_string(&mut data, table_offset + 52, 36, "default");
        write_u64(&mut data, table_offset + 52 + 40, 512);

        write_u64(&mut data, table_offset + 100 + 16, 512);
        write_c_string(&mut data, table_offset + 100 + 24, 36, "super");

        data
    }

    fn write_table_desc(data: &mut [u8], off: usize, offset: u32, entries: u32, size: u32) {
        write_u32(data, off, offset);
        write_u32(data, off + 4, entries);
        write_u32(data, off + 8, size);
    }

    fn write_c_string(data: &mut [u8], off: usize, len: usize, value: &str) {
        data[off..off + value.len()].copy_from_slice(value.as_bytes());
        data[off + value.len()..off + len].fill(0);
    }

    fn write_u32(data: &mut [u8], off: usize, value: u32) {
        data[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64(data: &mut [u8], off: usize, value: u64) {
        data[off..off + 8].copy_from_slice(&value.to_le_bytes());
    }
}
