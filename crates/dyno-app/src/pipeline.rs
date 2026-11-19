use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::Context;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::avb_descriptor::read_hashtree_params;
use crate::boot_spl::{
    BOOT_SPL_PROPERTY, BootSplPatchOutcome, PreparedVbmetaResign,
    prepare_vbmeta_for_descriptor_mutation, resign_image_with_security_patch, validate_spl_format,
};
use crate::events::{
    CommandKind, EventSink, MessageLevel, ProgressEvent, ProgressUnit, Prompt, PromptReply,
    StageKind,
};
use crate::fuck_lgsi::{
    FuckLgsiInput, FuckLgsiMode, FuckLgsiOutcome, LgsiFeatureChange, LgsiFeatureSkip,
    WORKSPACE_JSON_NAME, apply_fuck_lgsi_with_progress,
};
use crate::report::{
    DebloatPartition as ReportDebloatPartition, DebloatRecord as ReportDebloatRecord,
    LgsiChange as ReportLgsiChange, LgsiRecord as ReportLgsiRecord, LgsiSkip as ReportLgsiSkip,
    OverlayFileRecord as ReportOverlayFileRecord, OverlayRecord as ReportOverlayRecord,
    PipelineReport, PlusFileRecord as ReportPlusFileRecord,
    PlusPatchRecord as ReportPlusPatchRecord, PlusRecord as ReportPlusRecord,
    RollbackRecord as ReportRollbackRecord, SigningKeyChange as ReportSigningKeyChange,
    SplRecord as ReportSplRecord, SpoofFileRecord as ReportSpoofFileRecord,
    SpoofLoaderRecord as ReportSpoofLoaderRecord, SpoofRecord as ReportSpoofRecord,
    format_unix_to_iso8601_utc,
};
use crate::spl_patch::SplMutationOutcome;
use crate::system_spl::{
    SYSTEM_SPL_PROPERTY, apply_system_spl_mutation,
    validate_spl_format as validate_system_spl_format,
};
use crate::vendor_spl::{
    VENDOR_SPL_PROPERTY, apply_vendor_spl_mutation,
    validate_spl_format as validate_vendor_spl_format,
};
use crate::verify::run_verify_stage;

const PARTITION_IMAGE_EXTENSION_FALLBACK: [&str; 5] = ["img", "bin", "elf", "melf", "mbn"];
const DEBLOAT_LIST_NAME: &str = "debloat.txt";
const DEBLOAT_BLOBS_NAME: &str = "blobs.txt";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResignConfig {
    pub key: String,
    pub algorithm: Option<String>,
    pub force: bool,
    /// Unix timestamp to write into rollback_index of boot.img and vbmeta_system.img.
    /// When set, only those two images are processed; others are left untouched.
    /// The new value must be less than or equal to each image's current rollback_index.
    pub rollback_index: Option<u64>,
    /// New `com.android.build.boot.security_patch` value (YYYY-MM-DD) for boot.img.
    /// The image is re-signed regardless; the property is only rewritten when
    /// the requested date is strictly newer than the existing one.
    pub boot_spl: Option<String>,
    /// New `com.android.build.vendor.security_patch` value (YYYY-MM-DD) for
    /// vendor.img. Triggers an offline byte patch on `/vendor/build.prop`,
    /// dm-verity hash tree regeneration, and a propagation pass into vbmeta.img
    /// so the resign loop signs over the new bytes. Skipped (warn-only) when
    /// the requested date is not strictly newer than the existing value.
    pub vendor_spl: Option<String>,
    /// New `com.android.build.system.security_patch` value (YYYY-MM-DD) for
    /// system.img. Triggers an offline byte patch on `/system/build.prop`'s
    /// `ro.build.version.security_patch` (the value Settings shows as the
    /// Android security update), dm-verity hash tree regeneration, and a
    /// propagation pass into vbmeta_system.img so the resign loop signs over
    /// the new bytes. Skipped (warn-only) when the requested date is not
    /// strictly newer than the existing value.
    pub system_spl: Option<String>,
    /// When set, run `--fuck-lgsi`: extract `lgsi_build_info.html` from
    /// product.img, render the per-feature `Enabled State` table as
    /// `<out>/lgsi_features.json`, optionally pause for the user to edit
    /// the JSON, then patch each changed feature's
    /// `LgsiFeatureInfo.<init>` registration site inside
    /// `system.img/system/framework/framework.jar`. Regenerates system.img
    /// dm-verity and propagates the new root digest into vbmeta_system.img
    /// so the resign loop signs over the patched bytes. The
    /// [`FuckLgsiMode`] picks between the default interactive
    /// pause-on-Enter flow ([`FuckLgsiMode::Interactive`]) and the
    /// non-interactive scripted mode reading a pre-edited JSON
    /// ([`FuckLgsiMode::Config`]), retained as `<out>/lgsi_features.json`.
    /// No-ops when no edits are made.
    pub fuck_lgsi: Option<FuckLgsiMode>,
    /// When set, run `--debloat`: scan the unpacked super partitions
    /// (`system.img`/`product.img`/`vendor.img` …) in the working dir, create
    /// `<out>/debloat.txt`, pause for the user to list files/folders to remove, then hide those
    /// dirents from the ext4 images (no mount), regenerate dm-verity, and
    /// propagate the new root digests into the owning vbmeta images so the
    /// resign loop signs over them. Invalid paths are ignored. The mode
    /// selects interactive (edit `debloat.txt` + Enter) or list-file (copy a
    /// caller-provided path list to `debloat.txt`) removal input. The generated
    /// `blobs.txt` catalog is removed once input is collected.
    pub debloat: Option<crate::debloat::DebloatMode>,
    /// Static RRO APKs to insert into `vendor.img:/overlay/` during
    /// resign. Android scans `/vendor/overlay/**` at boot (recursively) and
    /// enables static overlays automatically; a preinstalled overlay needs no
    /// signature match unless the target declares an `<overlayable>`. The APK
    /// bytes are written into freshly allocated ext4 inodes/blocks/directory
    /// entries (no mount), the partition's dm-verity hash tree is regenerated
    /// once by the deferred pass, and the new root digest is propagated into
    /// vbmeta_system.img so the resign loop signs over it. `report.html`
    /// records each inserted file by name, size and SHA-256.
    pub add_overlay: Vec<PathBuf>,
    /// JSON file for `--add-spoof`: an array of `{"package", "props"}`
    /// entries. The validated per-app overrides are installed as
    /// `system.img:/system/etc/spoof/spoof.prop` next to
    /// `system.img:/system/lib64/libspoof.so` (read from the JSON's
    /// directory), `app_process64` and `bootanimation` get `libspoof.so` as
    /// their first `DT_NEEDED` entry, and a legacy `LD_PRELOAD` line in the
    /// 64-bit zygote service is removed. system.img dm-verity is regenerated
    /// by the deferred pass and vbmeta_system.img is re-signed.
    pub add_spoof: Option<PathBuf>,
    /// Paths to external `.dbp` (DynoBox Patch) files applied via `--plus`.
    /// Each is a TOML document of size-preserving dex ops targeting APKs
    /// inside the partition images (see [`crate::dbp`]). Every partition an
    /// op touches has its dm-verity regenerated once by the deferred pass and
    /// the new root digest propagated into the owning vbmeta so the resign
    /// loop signs over the patched bytes.
    pub plus: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackRequest {
    pub input: PathBuf,
    pub output: PathBuf,
    pub integrity_key: Option<PathBuf>,
    pub resign: Option<ResignConfig>,
    pub repack: bool,
    pub complete: bool,
    /// When true, write `blobs.txt` + `lgsi_features.json` into the output.
    /// Read-only inventory of the unpacked super partitions; needs no resign.
    pub info: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyRequest {
    pub input: PathBuf,
    pub output: PathBuf,
    pub integrity_key: Option<PathBuf>,
    pub ota_zips: Vec<PathBuf>,
    pub force_unpack: bool,
    pub resign: Option<ResignConfig>,
    pub repack: bool,
    pub complete: bool,
    /// When true, write `blobs.txt` + `lgsi_features.json` into the output.
    pub info: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResignRequest {
    pub input: PathBuf,
    pub output: PathBuf,
    pub integrity_key: Option<PathBuf>,
    pub config: ResignConfig,
    pub repack: bool,
    /// When true, write `blobs.txt` + `lgsi_features.json` into the output.
    pub info: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepackRequest {
    pub input: PathBuf,
    pub output: PathBuf,
    pub integrity_key: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct TransferStats {
    hard_links: usize,
    copies: usize,
    moved: usize,
}

impl TransferStats {
    fn record(&mut self, method: FileMaterializationMethod) {
        match method {
            FileMaterializationMethod::HardLink => self.hard_links += 1,
            FileMaterializationMethod::Copy => self.copies += 1,
        }
    }

    fn merge(&mut self, other: TransferStats) {
        self.hard_links += other.hard_links;
        self.copies += other.copies;
        self.moved += other.moved;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct PrepareRepackStats {
    xml_count: usize,
    super_count: usize,
    image_count: usize,
    transfers: TransferStats,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileMaterializationMethod {
    HardLink,
    Copy,
}

pub fn default_output_name_for_unpack(resign: bool, repack: bool) -> &'static str {
    if repack {
        "output_repack"
    } else if resign {
        "output_resign"
    } else {
        "output_unpack"
    }
}

pub fn default_output_name_for_apply(resign: bool, repack: bool) -> &'static str {
    if repack {
        "output_repack"
    } else if resign {
        "output_resign"
    } else {
        "output_apply"
    }
}

pub fn default_output_name_for_resign(repack: bool) -> &'static str {
    if repack {
        "output_repack"
    } else {
        "output_resign"
    }
}

pub fn run_unpack<S>(request: &UnpackRequest, events: &mut S) -> anyhow::Result<()>
where
    S: EventSink,
{
    run_unpack_with_ops(request, events, &RealPipelineOps)
}

pub fn run_apply<S>(request: &ApplyRequest, events: &mut S) -> anyhow::Result<()>
where
    S: EventSink,
{
    run_apply_with_ops(request, events, &RealPipelineOps)
}

pub fn run_resign<S>(request: &ResignRequest, events: &mut S) -> anyhow::Result<()>
where
    S: EventSink,
{
    run_resign_with_ops(request, events, &RealPipelineOps)
}

pub fn run_repack<S>(request: &RepackRequest, events: &mut S) -> anyhow::Result<()>
where
    S: EventSink,
{
    run_repack_with_ops(request, events, &RealPipelineOps)
}

trait PipelineOps {
    fn unpack_stage(
        &self,
        input: &Path,
        out_dir: &Path,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()>;

    fn prepare_image_workspace_from_unpack(
        &self,
        base_input_dir: &Path,
        unpacked_image_dir: &Path,
        stage_dir: &Path,
    ) -> anyhow::Result<TransferStats>;

    fn apply_preflight(
        &self,
        ota_zips: &[PathBuf],
        scratch_dir: &Path,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()>;

    fn apply_stage(
        &self,
        input: &Path,
        out_dir: &Path,
        ota_zips: &[PathBuf],
        force_unpack: bool,
        scratch_dir: &Path,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()>;

    fn resign_stage(
        &self,
        input: &Path,
        out_dir: &Path,
        config: &ResignConfig,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()>;

    /// Resign with a disposable input staging directory: files are moved
    /// instead of copied. Defaults to the copying behaviour.
    fn resign_stage_moving_inputs(
        &self,
        input: &Path,
        out_dir: &Path,
        config: &ResignConfig,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()> {
        self.resign_stage(input, out_dir, config, events)
    }

    fn repack_pipeline(
        &self,
        base_input_dir: &Path,
        image_dir: &Path,
        final_output_dir: &Path,
        scratch_dir: &Path,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()>;

    fn repack_stage(
        &self,
        input: &Path,
        out_dir: &Path,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()>;

    fn verify_stage(&self, output_dir: &Path, events: &mut dyn EventSink) -> anyhow::Result<()>;

    fn finalize_report(&self, output_dir: &Path) -> anyhow::Result<()>;

    fn seal_output(
        &self,
        output_dir: &Path,
        resign_performed: bool,
        input_artifacts: &[crate::integrity::ManifestArtifact],
        integrity_key: Option<&Path>,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()>;
}

struct RealPipelineOps;

impl PipelineOps for RealPipelineOps {
    fn unpack_stage(
        &self,
        input: &Path,
        out_dir: &Path,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()> {
        run_unpack_stage(input, out_dir, events)
    }

    fn prepare_image_workspace_from_unpack(
        &self,
        base_input_dir: &Path,
        unpacked_image_dir: &Path,
        stage_dir: &Path,
    ) -> anyhow::Result<TransferStats> {
        prepare_image_workspace_from_unpack(base_input_dir, unpacked_image_dir, stage_dir)
    }

    fn apply_preflight(
        &self,
        ota_zips: &[PathBuf],
        scratch_dir: &Path,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()> {
        run_apply_preflight(ota_zips, scratch_dir, events)
    }

    fn apply_stage(
        &self,
        input: &Path,
        out_dir: &Path,
        ota_zips: &[PathBuf],
        force_unpack: bool,
        scratch_dir: &Path,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()> {
        run_apply_stage(input, out_dir, ota_zips, force_unpack, scratch_dir, events)
    }

    fn resign_stage(
        &self,
        input: &Path,
        out_dir: &Path,
        config: &ResignConfig,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()> {
        run_resign_stage(input, out_dir, config, events)
    }

    fn resign_stage_moving_inputs(
        &self,
        input: &Path,
        out_dir: &Path,
        config: &ResignConfig,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()> {
        run_resign_stage_impl(input, out_dir, config, events, true)
    }

    fn repack_pipeline(
        &self,
        base_input_dir: &Path,
        image_dir: &Path,
        final_output_dir: &Path,
        scratch_dir: &Path,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()> {
        run_repack_pipeline(
            base_input_dir,
            image_dir,
            final_output_dir,
            scratch_dir,
            events,
        )
    }

    fn repack_stage(
        &self,
        input: &Path,
        out_dir: &Path,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()> {
        run_repack_stage(input, out_dir, events)
    }

    fn verify_stage(&self, output_dir: &Path, events: &mut dyn EventSink) -> anyhow::Result<()> {
        run_verify_stage(output_dir, events)
    }

    fn finalize_report(&self, output_dir: &Path) -> anyhow::Result<()> {
        crate::report::finalize_verified_report(&output_dir.join("report.html"))?;
        Ok(())
    }

    fn seal_output(
        &self,
        output_dir: &Path,
        resign_performed: bool,
        input_artifacts: &[crate::integrity::ManifestArtifact],
        integrity_key: Option<&Path>,
        events: &mut dyn EventSink,
    ) -> anyhow::Result<()> {
        message(
            events,
            MessageLevel::Info,
            "manifest: hashing output".to_string(),
        );
        let manifest = crate::integrity::write_output_manifest_for_dir_with_input_artifacts(
            output_dir,
            crate::report::now_iso8601(),
            crate::integrity::OutputManifestOptions {
                semantic_verification: true,
                resign_performed,
            },
            input_artifacts,
        )?;
        if resign_performed
            && output_dir
                .join(crate::integrity::RESIGN_EXCLUDED_ROOT_ARTIFACT)
                .is_file()
        {
            message(
                events,
                MessageLevel::Info,
                "manifest: root abl.elf excluded after resign".to_string(),
            );
        }
        message(
            events,
            MessageLevel::Info,
            format!(
                "manifest: {} input digests, {} output digests",
                manifest.input_artifacts.len(),
                manifest.artifacts.len()
            ),
        );
        if let Some(private_key) = integrity_key {
            let key_id = crate::integrity_signature::sign_output_manifest(output_dir, private_key)?;
            message(
                events,
                MessageLevel::Info,
                format!("manifest: signed (Ed25519, key {key_id})"),
            );
        }
        Ok(())
    }
}

fn verify_and_finalize_output<O>(
    ops: &O,
    output_dir: &Path,
    resign_performed: bool,
    input_artifacts: &[crate::integrity::ManifestArtifact],
    integrity_key: Option<&Path>,
    seal_manifest: bool,
    events: &mut dyn EventSink,
) -> anyhow::Result<()>
where
    O: PipelineOps + ?Sized,
{
    let verify_started = std::time::Instant::now();
    ops.verify_stage(output_dir, events)?;
    message(
        events,
        MessageLevel::Info,
        format!("verify: {:.1}s", verify_started.elapsed().as_secs_f64()),
    );
    ops.finalize_report(output_dir)?;
    if !seal_manifest {
        // `dynobox-manifest.json` is only sealed for repack outputs; without
        // it a signing key has nothing to sign.
        if integrity_key.is_some() {
            message(
                events,
                MessageLevel::Warning,
                "manifest: --integrity-key ignored without repack; no manifest written".to_string(),
            );
        }
        return Ok(());
    }
    let seal_started = std::time::Instant::now();
    let sealed = ops.seal_output(
        output_dir,
        resign_performed,
        input_artifacts,
        integrity_key,
        events,
    );
    if sealed.is_ok() {
        message(
            events,
            MessageLevel::Info,
            format!(
                "manifest: hashed output in {:.1}s",
                seal_started.elapsed().as_secs_f64()
            ),
        );
    }
    sealed
}

fn capture_original_input_artifacts(
    input: &Path,
    events: &mut dyn EventSink,
) -> anyhow::Result<Vec<crate::integrity::ManifestArtifact>> {
    // --repack records the original input images in the output manifest, so
    // this hashes every .img before the pipeline starts. Announce the size
    // first: a multi-GB input otherwise looks like a hang.
    let (count, bytes) = crate::integrity::input_image_inventory(input)?;
    if count > 0 {
        message(
            events,
            MessageLevel::Info,
            format!(
                "input: hashing {count} images ({:.1} GiB) for the output manifest",
                bytes as f64 / (1024.0 * 1024.0 * 1024.0)
            ),
        );
    }
    let started = std::time::Instant::now();
    let artifacts = crate::integrity::collect_input_image_artifacts(input)?;
    message(
        events,
        MessageLevel::Info,
        format!(
            "input: {} image SHA-256 digests captured in {:.1}s",
            artifacts.len(),
            started.elapsed().as_secs_f64()
        ),
    );
    Ok(artifacts)
}

fn run_unpack_with_ops<S, O>(request: &UnpackRequest, events: &mut S, ops: &O) -> anyhow::Result<()>
where
    S: EventSink,
    O: PipelineOps,
{
    let protected = collect_secondary_protected_paths(None, request.resign.as_ref());
    validate_integrity_signing_key(request.integrity_key.as_deref())?;
    assert_integrity_key_outside_input(request.integrity_key.as_deref(), &request.input)?;
    let mut protected_refs: Vec<&Path> = vec![&request.input];
    protected_refs.extend(protected.iter().map(PathBuf::as_path));
    protected_refs.extend(request.integrity_key.as_deref());
    assert_safe_to_wipe(&request.output, &protected_refs)?;
    events.emit(ProgressEvent::CommandStarted {
        command: CommandKind::Unpack,
        input: request.input.clone(),
        output: request.output.clone(),
    });
    // The manifest inventory is only sealed for repack outputs; skip the
    // input hashing entirely otherwise.
    let input_artifacts = if request.repack {
        capture_original_input_artifacts(&request.input, events)?
    } else {
        Vec::new()
    };

    let temp_root = create_pipeline_temp_root(&request.output)?;
    let decrypted_input = auto_decrypt_xml_if_needed(&request.input, temp_root.path(), events)?;
    let input_dir = decrypted_input.as_deref().unwrap_or(&request.input);

    if request.resign.is_none() && !request.repack {
        ops.unpack_stage(input_dir, &request.output, events)?;
        run_info_if_requested(request.info, &request.output, &request.output, events)?;
        return verify_and_finalize_output(
            ops,
            &request.output,
            request.resign.is_some(),
            &input_artifacts,
            request.integrity_key.as_deref(),
            false,
            events,
        );
    }

    let unpack_stage_dir = temp_root.path().join("unpack_stage");
    ops.unpack_stage(input_dir, &unpack_stage_dir, events)?;

    let image_stage_dir = temp_root.path().join("image_stage");
    let prep_stats =
        ops.prepare_image_workspace_from_unpack(input_dir, &unpack_stage_dir, &image_stage_dir)?;
    message(
        events,
        MessageLevel::Info,
        format!(
            "unpack workspace: {} hardlinks, {} copies",
            prep_stats.hard_links, prep_stats.copies
        ),
    );

    let mut current_image_dir = image_stage_dir;

    let mut staged_resign_dir: Option<PathBuf> = None;
    if let Some(config) = &request.resign {
        let resign_out_dir = if request.repack {
            temp_root.path().join("resign_stage")
        } else {
            request.output.clone()
        };
        ops.resign_stage(&current_image_dir, &resign_out_dir, config, events)?;
        if request.repack {
            staged_resign_dir = Some(resign_out_dir.clone());
        }
        current_image_dir = resign_out_dir;
    }

    if request.repack {
        ops.repack_pipeline(
            input_dir,
            &current_image_dir,
            &request.output,
            temp_root.path(),
            events,
        )?;
    }

    if request.complete {
        complete_output_from_input(input_dir, &request.output, request.repack, events)?;
    }

    if let Some(dir) = &staged_resign_dir {
        propagate_resign_artifacts(dir, &request.output, events);
    }

    if request.info {
        let source = if request.repack {
            &current_image_dir
        } else {
            &request.output
        };
        run_info_if_requested(true, source, &request.output, events)?;
    }

    verify_and_finalize_output(
        ops,
        &request.output,
        request.resign.is_some(),
        &input_artifacts,
        request.integrity_key.as_deref(),
        request.repack,
        events,
    )
}

fn run_apply_with_ops<S, O>(request: &ApplyRequest, events: &mut S, ops: &O) -> anyhow::Result<()>
where
    S: EventSink,
    O: PipelineOps,
{
    let protected =
        collect_secondary_protected_paths(Some(&request.ota_zips), request.resign.as_ref());
    validate_integrity_signing_key(request.integrity_key.as_deref())?;
    assert_integrity_key_outside_input(request.integrity_key.as_deref(), &request.input)?;
    let mut protected_refs: Vec<&Path> = vec![&request.input];
    protected_refs.extend(protected.iter().map(PathBuf::as_path));
    protected_refs.extend(request.integrity_key.as_deref());
    assert_safe_to_wipe(&request.output, &protected_refs)?;
    events.emit(ProgressEvent::CommandStarted {
        command: CommandKind::Apply,
        input: request.input.clone(),
        output: request.output.clone(),
    });
    let input_artifacts = if request.repack {
        capture_original_input_artifacts(&request.input, events)?
    } else {
        Vec::new()
    };

    let temp_root = create_pipeline_temp_root(&request.output)?;
    ops.apply_preflight(&request.ota_zips, temp_root.path(), events)?;
    let decrypted_input = auto_decrypt_xml_if_needed(&request.input, temp_root.path(), events)?;
    let input_dir = decrypted_input.as_deref().unwrap_or(&request.input);
    let pipeline_mode = request.resign.is_some() || request.repack;
    let apply_out_dir = if pipeline_mode {
        temp_root.path().join("apply_stage")
    } else {
        request.output.clone()
    };

    ops.apply_stage(
        input_dir,
        &apply_out_dir,
        &request.ota_zips,
        request.force_unpack,
        temp_root.path(),
        events,
    )?;

    let mut current_image_dir = apply_out_dir;
    let mut staged_resign_dir: Option<PathBuf> = None;

    if let Some(config) = &request.resign {
        let resign_out_dir = if request.repack {
            temp_root.path().join("resign_stage")
        } else {
            request.output.clone()
        };
        ops.resign_stage_moving_inputs(&current_image_dir, &resign_out_dir, config, events)?;
        if request.repack {
            staged_resign_dir = Some(resign_out_dir.clone());
        }
        current_image_dir = resign_out_dir;
    }

    if request.repack {
        ops.repack_pipeline(
            input_dir,
            &current_image_dir,
            &request.output,
            temp_root.path(),
            events,
        )?;
    }

    if request.complete {
        complete_output_from_input(input_dir, &request.output, request.repack, events)?;
    }

    if let Some(dir) = &staged_resign_dir {
        propagate_resign_artifacts(dir, &request.output, events);
    }

    if request.info {
        let source = if request.repack {
            &current_image_dir
        } else {
            &request.output
        };
        run_info_if_requested(true, source, &request.output, events)?;
    }

    verify_and_finalize_output(
        ops,
        &request.output,
        request.resign.is_some(),
        &input_artifacts,
        request.integrity_key.as_deref(),
        request.repack,
        events,
    )
}

fn run_resign_with_ops<S, O>(request: &ResignRequest, events: &mut S, ops: &O) -> anyhow::Result<()>
where
    S: EventSink,
    O: PipelineOps,
{
    let protected = collect_secondary_protected_paths(None, Some(&request.config));
    validate_integrity_signing_key(request.integrity_key.as_deref())?;
    assert_integrity_key_outside_input(request.integrity_key.as_deref(), &request.input)?;
    let mut protected_refs: Vec<&Path> = vec![&request.input];
    protected_refs.extend(protected.iter().map(PathBuf::as_path));
    protected_refs.extend(request.integrity_key.as_deref());
    assert_safe_to_wipe(&request.output, &protected_refs)?;
    events.emit(ProgressEvent::CommandStarted {
        command: CommandKind::Resign,
        input: request.input.clone(),
        output: request.output.clone(),
    });
    let input_artifacts = if request.repack {
        capture_original_input_artifacts(&request.input, events)?
    } else {
        Vec::new()
    };

    let temp_root = create_pipeline_temp_root(&request.output)?;
    let decrypted_input = auto_decrypt_xml_if_needed(&request.input, temp_root.path(), events)?;
    let decrypted_dir = decrypted_input.as_deref().unwrap_or(&request.input);
    let effective_input = auto_unpack_if_needed(decrypted_dir, temp_root.path(), events, ops)?;
    let input_dir = effective_input.as_deref().unwrap_or(decrypted_dir);

    if !request.repack {
        ops.resign_stage(input_dir, &request.output, &request.config, events)?;
        run_info_if_requested(request.info, &request.output, &request.output, events)?;
        return verify_and_finalize_output(
            ops,
            &request.output,
            true,
            &input_artifacts,
            request.integrity_key.as_deref(),
            false,
            events,
        );
    }

    let resign_stage_dir = temp_root.path().join("resign_stage");
    ops.resign_stage(input_dir, &resign_stage_dir, &request.config, events)?;
    ops.repack_pipeline(
        decrypted_dir,
        &resign_stage_dir,
        &request.output,
        temp_root.path(),
        events,
    )?;
    propagate_resign_artifacts(&resign_stage_dir, &request.output, events);
    run_info_if_requested(request.info, &resign_stage_dir, &request.output, events)?;
    verify_and_finalize_output(
        ops,
        &request.output,
        true,
        &input_artifacts,
        request.integrity_key.as_deref(),
        true,
        events,
    )
}

/// `--info`: dump `blobs.txt` + `lgsi_features.json` from `source_dir` (the
/// directory holding the unpacked partition images) into `dest_dir` (the
/// final pipeline output). Read-only; missing sources warn and skip.
fn run_info_if_requested<S>(
    enabled: bool,
    source_dir: &Path,
    dest_dir: &Path,
    events: &mut S,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    if !enabled {
        return Ok(());
    }
    crate::info::dump_info(source_dir, dest_dir, events)?;
    Ok(())
}

/// Copy retained resign artifacts from a temporary resign stage to the final
/// pipeline output. The report and configured feature inputs are written into
/// the stage before repack, which is later discarded.
fn propagate_resign_artifacts<S>(staged_resign_dir: &Path, final_output_dir: &Path, events: &mut S)
where
    S: EventSink + ?Sized,
{
    let src = staged_resign_dir.join("report.html");
    if src.exists() {
        let dst = final_output_dir.join("report.html");
        // `std::fs::copy` on Windows uses CopyFileExW, which fails with
        // ERROR_SHARING_VIOLATION (os error 32) when the destination is
        // already open in another process — common when the user is
        // re-running the pipeline with `report.html` from a prior run open
        // in a browser tab. Read source bytes once and write through
        // `std::fs::write`, which opens the destination with explicit
        // truncate semantics and recovers in this case.
        match std::fs::read(&src) {
            Ok(bytes) => {
                let html = crate::report::rewrite_report_output_dir(
                    &String::from_utf8_lossy(&bytes),
                    final_output_dir,
                );
                if let Err(e) = std::fs::write(&dst, html) {
                    message(
                        events,
                        MessageLevel::Warning,
                        format!(
                            "report: could not write {}: {e}; close any open report viewer and retry",
                            dst.display()
                        ),
                    );
                }
            }
            Err(e) => message(
                events,
                MessageLevel::Warning,
                format!("report: could not read {}: {e}", src.display()),
            ),
        }
    }

    for name in [WORKSPACE_JSON_NAME, DEBLOAT_LIST_NAME] {
        let src = staged_resign_dir.join(name);
        if !src.exists() {
            continue;
        }
        let dst = final_output_dir.join(name);
        let bytes = match std::fs::read(&src) {
            Ok(bytes) => bytes,
            Err(e) => {
                message(
                    events,
                    MessageLevel::Warning,
                    format!("input: could not read {}: {e}", src.display()),
                );
                continue;
            }
        };
        if let Err(e) = std::fs::write(&dst, bytes) {
            message(
                events,
                MessageLevel::Warning,
                format!("input: could not retain {}: {e}", dst.display()),
            );
        }
    }
}

fn run_repack_with_ops<S, O>(request: &RepackRequest, events: &mut S, ops: &O) -> anyhow::Result<()>
where
    S: EventSink,
    O: PipelineOps,
{
    validate_integrity_signing_key(request.integrity_key.as_deref())?;
    assert_integrity_key_outside_input(request.integrity_key.as_deref(), &request.input)?;
    let mut protected_refs: Vec<&Path> = vec![&request.input];
    protected_refs.extend(request.integrity_key.as_deref());
    assert_safe_to_wipe(&request.output, &protected_refs)?;
    events.emit(ProgressEvent::CommandStarted {
        command: CommandKind::Repack,
        input: request.input.clone(),
        output: request.output.clone(),
    });
    let input_artifacts = capture_original_input_artifacts(&request.input, events)?;

    let temp_root = create_pipeline_temp_root(&request.output)?;
    let decrypted_input = auto_decrypt_xml_if_needed(&request.input, temp_root.path(), events)?;
    let decrypted_dir = decrypted_input.as_deref().unwrap_or(&request.input);
    let effective_input = auto_unpack_if_needed(decrypted_dir, temp_root.path(), events, ops)?;
    let input_dir = effective_input.as_deref().unwrap_or(decrypted_dir);

    ops.repack_stage(input_dir, &request.output, events)?;
    verify_and_finalize_output(
        ops,
        &request.output,
        false,
        &input_artifacts,
        request.integrity_key.as_deref(),
        true,
        events,
    )
}

/// Check if the input directory has super chunks but no standalone dynamic
/// partition files. If so, auto-unpack super into a temp workspace and merge
/// with original input files. Returns Some(workspace_path) if unpack was
/// performed, None if not needed.
fn auto_unpack_if_needed<S, O>(
    input: &Path,
    scratch_dir: &Path,
    events: &mut S,
    ops: &O,
) -> anyhow::Result<Option<PathBuf>>
where
    S: EventSink,
    O: PipelineOps + ?Sized,
{
    let catalog = match dynobox_xml::XmlCatalog::from_dir(input) {
        Ok(c) => c,
        Err(_) => return Ok(None),
    };
    let layout = match load_super_layout(&catalog, input) {
        Ok(Some(l)) => l,
        _ => return Ok(None),
    };
    let dynamic_names = layout.dynamic_partition_names();
    if dynamic_names.is_empty() {
        return Ok(None);
    }

    // Check if any standalone dynamic partition file already exists.
    let has_standalone = dynamic_names.iter().any(|name| {
        let img = input.join(format!("{name}.img"));
        img.exists()
    });
    if has_standalone {
        return Ok(None);
    }

    // No standalone dynamic partition files found — auto-unpack.
    let unpack_dir = scratch_dir.join("_auto_unpack_super");
    ops.unpack_stage(input, &unpack_dir, events)?;

    // Merge: copy all non-super original files + unpacked partitions into workspace.
    let workspace_dir = scratch_dir.join("auto_unpack_workspace");
    recreate_dir(&workspace_dir)?;
    copy_all_top_level_files(input, &workspace_dir)?;
    copy_all_top_level_files(&unpack_dir, &workspace_dir)?;

    message(
        events,
        MessageLevel::Info,
        format!(
            "auto_unpack: extracted {} dynamic partitions from super",
            dynamic_names.len()
        ),
    );

    Ok(Some(workspace_dir))
}

/// If the input directory has no `rawprogram*.xml` but has `*.x` encrypted
/// files, decrypt each `.x` → `.xml` into a scratch workspace (with all other
/// input files hardlinked) and return the workspace path. Returns None when
/// no decryption is needed.
fn auto_decrypt_xml_if_needed<S>(
    input: &Path,
    scratch_dir: &Path,
    events: &mut S,
) -> anyhow::Result<Option<PathBuf>>
where
    S: EventSink,
{
    let mut has_xml = false;
    let mut x_files: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(input)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("rawprogram") && lower.ends_with(".xml") {
            has_xml = true;
        }
        if lower.ends_with(".x") {
            x_files.push(path);
        }
    }

    if has_xml || x_files.is_empty() {
        return Ok(None);
    }

    let workspace_dir = scratch_dir.join("_auto_decrypt_xml");
    recreate_dir(&workspace_dir)?;

    for entry in std::fs::read_dir(input)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let file_name = path.file_name().unwrap();
        let lower = file_name.to_string_lossy().to_ascii_lowercase();
        if lower.ends_with(".x") {
            continue;
        }
        materialize_file_with_fallback(&path, &workspace_dir.join(file_name))?;
    }

    let mut decrypted = 0usize;
    for x_path in &x_files {
        let stem = x_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if stem.is_empty() {
            continue;
        }
        let out = workspace_dir.join(format!("{stem}.xml"));
        dynobox_xml::decrypt_file(x_path, &out)
            .with_context(|| format!("failed to decrypt {}", x_path.display()))?;
        decrypted += 1;
    }

    message(
        events,
        MessageLevel::Info,
        format!("input: decrypted {decrypted} .x files to .xml"),
    );

    Ok(Some(workspace_dir))
}

fn run_apply_preflight<S>(
    ota_zips: &[PathBuf],
    scratch_dir: &Path,
    events: &mut S,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    events.emit(ProgressEvent::StageStarted {
        stage: StageKind::Preflight,
    });
    let preflight_started = std::time::Instant::now();

    let mut aggregate_counts = BTreeMap::new();
    let mut total_partitions = 0usize;
    let mut total_operations = 0usize;
    let mut unsupported_messages = Vec::new();

    for (index, zip_path) in ota_zips.iter().enumerate() {
        // `payload.bin` is STORED in every real OTA zip, so the manifest can be
        // read straight out of the archive without extracting the payload.
        let preflight_dir = scratch_dir.join(format!("preflight_ota_{index}"));
        let payload = dynobox_payload::Payload::open_ota(zip_path, &preflight_dir)?;
        let report = dynobox_payload::inspect_payload_from(&payload)?;

        total_partitions += report.partition_count;
        total_operations += report.total_operations;
        for (name, count) in report.operation_counts {
            *aggregate_counts.entry(name).or_insert(0usize) += count;
        }

        if report.unsupported_operations.is_empty() {
            message(
                events,
                MessageLevel::Info,
                format!(
                    "preflight {}: {} partitions, {} ops",
                    zip_path.display(),
                    report.partition_count,
                    report.total_operations
                ),
            );
        } else {
            for unsupported in report.unsupported_operations {
                unsupported_messages.push(format!(
                    "preflight {}: {} op #{} {} ({})",
                    zip_path.display(),
                    unsupported.partition_name,
                    unsupported.operation_index,
                    unsupported.detail_name,
                    unsupported.reason
                ));
            }
        }
    }

    let op_summary = if aggregate_counts.is_empty() {
        "none".to_string()
    } else {
        aggregate_counts
            .iter()
            .map(|(name, count)| format!("{name} {count}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    message(
        events,
        MessageLevel::Info,
        format!(
            "preflight: {} zips, {} partitions, {} ops ({})",
            ota_zips.len(),
            total_partitions,
            total_operations,
            op_summary
        ),
    );
    message(
        events,
        MessageLevel::Info,
        format!(
            "preflight: manifest scan in {:.2}s",
            preflight_started.elapsed().as_secs_f64()
        ),
    );

    if !unsupported_messages.is_empty() {
        for detail in unsupported_messages.iter().take(10) {
            message(events, MessageLevel::Warning, detail.clone());
        }
        if unsupported_messages.len() > 10 {
            message(
                events,
                MessageLevel::Warning,
                format!(
                    "preflight: {} more unsupported entries omitted",
                    unsupported_messages.len() - 10
                ),
            );
        }
        anyhow::bail!("Apply preflight failed. Unsupported OTA operations found before patching.");
    }

    events.emit(ProgressEvent::StageCompleted {
        stage: StageKind::Preflight,
    });
    Ok(())
}

fn run_unpack_stage<S>(input: &Path, out_dir: &Path, events: &mut S) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    events.emit(ProgressEvent::StageStarted {
        stage: StageKind::Unpack,
    });

    let _workspace = dynobox_core::workspace::Workspace::new(input, out_dir)?;
    recreate_dir_safe(out_dir, &[input])?;

    let catalog = dynobox_xml::XmlCatalog::from_dir(input)?;
    let layout = load_super_layout(&catalog, input)?
        .ok_or_else(|| anyhow::anyhow!("Super partition group not found in XML catalog."))?;
    message(
        events,
        MessageLevel::Info,
        format!(
            "unpack: super layout with {} partitions",
            layout.partitions.len()
        ),
    );

    let total_partitions = layout
        .partitions
        .iter()
        .filter(|p| p.slot_suffix() != Some("b") && p.logical_size() > 0)
        .count();
    let extracted = extract_partition_images_with_progress_events(
        events,
        StageKind::Unpack,
        &layout,
        out_dir,
        None,
        total_partitions,
    )?;
    message(
        events,
        MessageLevel::Info,
        format!("unpack: {} images unpacked", extracted.len()),
    );

    events.emit(ProgressEvent::StageCompleted {
        stage: StageKind::Unpack,
    });
    Ok(())
}

/// Run [`dynobox_super::extract_partition_images_with_progress`] and forward
/// its per-partition byte counter through `events` as paired
/// [`ProgressEvent::ItemStarted`] + [`ProgressEvent::ItemProgress`] events.
///
/// Throttling matches the OTA apply path: `ItemProgress` is emitted on
/// integer percent change plus a final tick at completion, so the bar
/// advances smoothly without spamming tracing output during the inner
/// 4 MiB chunk loop.
pub(crate) fn extract_partition_images_with_progress_events<S>(
    events: &mut S,
    stage: StageKind,
    layout: &dynobox_super::SuperLayout,
    out_dir: &Path,
    requested: Option<&[String]>,
    total_partitions: usize,
) -> anyhow::Result<std::collections::HashMap<String, PathBuf>>
where
    S: EventSink + ?Sized,
{
    let mut current_index: usize = 0;
    let mut current_item: Option<String> = None;
    let mut last_emitted_pct: i32 = -1;
    let mut callback = |name: &str, done: u64, total: u64| {
        if current_item.as_deref() != Some(name) {
            current_index += 1;
            current_item = Some(name.to_string());
            last_emitted_pct = -1;
            events.emit(ProgressEvent::ItemStarted {
                stage,
                current: current_index,
                total: total_partitions,
                item: name.to_string(),
            });
        }
        let pct = if total == 0 {
            100
        } else {
            ((done * 100) / total) as i32
        };
        let final_tick = total > 0 && done == total;
        if pct == last_emitted_pct && !final_tick {
            return;
        }
        last_emitted_pct = pct;
        events.emit(ProgressEvent::ItemProgress {
            stage,
            item: name.to_string(),
            done,
            total,
            unit: ProgressUnit::Bytes,
        });
    };
    let extracted = dynobox_super::extract_partition_images_with_progress(
        layout,
        out_dir,
        requested,
        Some(&mut callback),
    )?;
    Ok(extracted)
}

/// Run [`dynobox_payload::apply_partition_payload_with_progress`] and forward
/// its per-op progress through `events` as throttled
/// [`ProgressEvent::ItemProgress`] events. Emits when the integer percentage
/// changes (~100 events per partition) plus a final `done == total` event,
/// so the CLI bar advances smoothly without spamming tracing output.
// The payload API is positional; grouping these into a struct would only
// duplicate the same argument list at both call sites.
#[allow(clippy::too_many_arguments)]
fn apply_payload_with_event_progress<S>(
    events: &mut S,
    stage: StageKind,
    item: &str,
    payload: &dynobox_payload::Payload,
    metadata: &dynobox_payload::PayloadMetadata,
    manifest: &dynobox_payload::payload::proto::DeltaArchiveManifest,
    old_image: &Path,
    new_image: &Path,
    block_size: u32,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    let mut last_emitted_pct: i32 = -1;
    let mut last_emitted_done: u64 = u64::MAX;
    let mut callback = |done: u64, total: u64| {
        let pct = if total == 0 {
            100
        } else {
            ((done * 100) / total) as i32
        };
        let final_tick = total > 0 && done == total;
        if pct == last_emitted_pct && !final_tick && last_emitted_done != u64::MAX {
            return;
        }
        last_emitted_pct = pct;
        last_emitted_done = done;
        events.emit(ProgressEvent::ItemProgress {
            stage,
            item: item.to_string(),
            done,
            total,
            unit: ProgressUnit::Bytes,
        });
    };
    dynobox_payload::apply_partition_payload_from(
        payload,
        metadata,
        manifest,
        item,
        old_image,
        new_image,
        block_size,
        Some(&mut callback),
    )?;
    Ok(())
}

fn run_apply_stage<S>(
    input: &Path,
    out_dir: &Path,
    ota_zips: &[PathBuf],
    force_unpack: bool,
    scratch_dir: &Path,
    events: &mut S,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    events.emit(ProgressEvent::StageStarted {
        stage: StageKind::Apply,
    });
    let apply_started = std::time::Instant::now();

    recreate_dir_safe(out_dir, &[input])?;

    let catalog = dynobox_xml::XmlCatalog::from_dir(input)?;
    let super_layout = load_super_layout(&catalog, input)?;

    let mut run = ApplyRun {
        input,
        out_dir,
        force_unpack,
        catalog,
        super_layout,
        auto_unpack_dir: scratch_dir.join("_auto_unpack_super"),
        auto_unpack_announced: false,
        auto_unpack_stage_open: false,
        payload_bytes: 0,
        written_bytes: 0,
        ops_seconds: 0.0,
        digest_seconds: 0.0,
        unpack_seconds: 0.0,
    };

    apply_initial_unpack(&mut run, events)?;

    for (zip_index, zip_path) in ota_zips.iter().enumerate() {
        apply_ota_zip(
            &mut run,
            zip_index,
            zip_path,
            ota_zips.len(),
            scratch_dir,
            events,
        )?;
    }

    let elapsed = apply_started.elapsed().as_secs_f64();
    let throughput = if elapsed > 0.0 {
        run.written_bytes as f64 / elapsed / (1024.0 * 1024.0)
    } else {
        0.0
    };
    message(
        events,
        MessageLevel::Info,
        format!(
            "apply: payload data {:.1} GiB, wrote {:.1} GiB in {:.1}s ({:.0} MiB/s; ops {:.1}s, digest {:.1}s, unpack {:.1}s)",
            gibibytes(run.payload_bytes),
            gibibytes(run.written_bytes),
            elapsed,
            throughput,
            run.ops_seconds,
            run.digest_seconds,
            run.unpack_seconds
        ),
    );

    if run.auto_unpack_stage_open {
        events.emit(ProgressEvent::StageCompleted {
            stage: StageKind::AutoUnpack,
        });
    }

    copy_rawprogram_xml_files(input, out_dir)?;

    events.emit(ProgressEvent::StageCompleted {
        stage: StageKind::Apply,
    });
    Ok(())
}

/// Apply-stage state shared by the phases of [`run_apply_stage`].
struct ApplyRun<'a> {
    input: &'a Path,
    out_dir: &'a Path,
    force_unpack: bool,
    catalog: dynobox_xml::XmlCatalog,
    super_layout: Option<dynobox_super::SuperLayout>,
    auto_unpack_dir: PathBuf,
    auto_unpack_announced: bool,
    auto_unpack_stage_open: bool,
    payload_bytes: u64,
    written_bytes: u64,
    ops_seconds: f64,
    digest_seconds: f64,
    unpack_seconds: f64,
}

/// One opened OTA payload, borrowed while its partitions are applied.
#[derive(Clone, Copy)]
struct ApplyPayload<'a> {
    payload: &'a dynobox_payload::Payload,
    metadata: &'a dynobox_payload::PayloadMetadata,
    manifest: &'a dynobox_payload::payload::proto::DeltaArchiveManifest,
    working_dir: &'a Path,
}

/// The forced super unpack (or the note that dynamic images will be unpacked
/// lazily) that runs before any OTA is applied.
fn apply_initial_unpack<S>(run: &mut ApplyRun<'_>, events: &mut S) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    let input = run.input;
    let force_unpack = run.force_unpack;
    let catalog = &run.catalog;
    let auto_unpack_dir = &run.auto_unpack_dir;

    if let Some(layout) = &run.super_layout {
        if force_unpack {
            events.emit(ProgressEvent::StageStarted {
                stage: StageKind::AutoUnpack,
            });
            message(
                events,
                MessageLevel::Info,
                format!(
                    "unpack: extracting {} dynamic partitions to {}",
                    layout.dynamic_partition_names().len(),
                    auto_unpack_dir.display()
                ),
            );
            let total_partitions = layout
                .partitions
                .iter()
                .filter(|p| p.slot_suffix() != Some("b") && p.logical_size() > 0)
                .count();
            let extracted = extract_partition_images_with_progress_events(
                events,
                StageKind::AutoUnpack,
                layout,
                auto_unpack_dir,
                None,
                total_partitions,
            )?;
            message(
                events,
                MessageLevel::Info,
                format!("unpack: {} images extracted", extracted.len()),
            );
            events.emit(ProgressEvent::StageCompleted {
                stage: StageKind::AutoUnpack,
            });
            run.auto_unpack_announced = true;
        } else {
            let missing_dynamic_count = layout
                .dynamic_partition_names()
                .into_iter()
                .filter(|name| {
                    let candidates = resolve_partition_source_candidates(catalog, name);
                    find_existing_filename_in_dir(input, &candidates).is_none()
                })
                .count();
            if missing_dynamic_count > 0 {
                message(
                    events,
                    MessageLevel::Info,
                    format!(
                        "apply: {} dynamic images have no standalone source; unpacking from super only if a payload op needs it",
                        missing_dynamic_count
                    ),
                );
            }
        }
    } else if force_unpack {
        message(
            events,
            MessageLevel::Warning,
            "unpack: no super layout; continuing without forced unpack".to_string(),
        );
    }
    Ok(())
}

/// Open one OTA zip and apply every partition its payload carries.
fn apply_ota_zip<S>(
    run: &mut ApplyRun<'_>,
    zip_index: usize,
    zip_path: &Path,
    zip_count: usize,
    scratch_dir: &Path,
    events: &mut S,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    message(
        events,
        MessageLevel::Info,
        format!(
            "apply: {} ({}/{})",
            zip_path.display(),
            zip_index + 1,
            zip_count
        ),
    );

    let working_dir = scratch_dir.join(format!("working_ota_{}", zip_index));
    std::fs::create_dir_all(&working_dir)?;
    let payload = dynobox_payload::Payload::open_ota(zip_path, &working_dir)?;
    let metadata = dynobox_payload::parse_payload_metadata_from(&payload)?;
    let manifest = dynobox_payload::read_manifest(&payload, &metadata)?;
    run.payload_bytes = run.payload_bytes.saturating_add(
        manifest
            .partitions
            .iter()
            .flat_map(|partition| partition.operations.iter())
            .map(|op| op.data_length.unwrap_or(0))
            .sum::<u64>(),
    );
    run.written_bytes = run.written_bytes.saturating_add(
        metadata
            .partitions
            .iter()
            .map(|partition| partition.new_size)
            .sum::<u64>(),
    );

    message(
        events,
        MessageLevel::Info,
        format!(
            "apply: payload version {}, block size {}, {} partitions",
            metadata.version,
            metadata.block_size,
            metadata.partitions.len()
        ),
    );

    let ctx = ApplyPayload {
        payload: &payload,
        metadata: &metadata,
        manifest: &manifest,
        working_dir: &working_dir,
    };
    for (partition_index, p_info) in metadata.partitions.iter().enumerate() {
        apply_payload_partition(run, ctx, partition_index, p_info, events)?;
    }
    Ok(())
}

/// Apply one payload partition: through its split layout when it has one,
/// otherwise onto the resolved whole-partition source image.
fn apply_payload_partition<S>(
    run: &mut ApplyRun<'_>,
    ctx: ApplyPayload<'_>,
    partition_index: usize,
    p_info: &dynobox_payload::payload::PayloadPartitionInfo,
    events: &mut S,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    let ApplyPayload {
        payload,
        metadata,
        manifest,
        working_dir,
    } = ctx;
    let input = run.input;

    validate_partition_digest_metadata(
        p_info.old_size,
        &p_info.old_hash,
        &format!("old partition `{}`", p_info.name),
    )?;
    validate_partition_digest_metadata(
        p_info.new_size,
        &p_info.new_hash,
        &format!("new partition `{}`", p_info.name),
    )?;

    let split_fragments = find_split_source_fragments(&run.catalog, &p_info.name);
    if apply_split_partition(run, ctx, partition_index, p_info, &split_fragments, events)? {
        return Ok(());
    }

    let (filename, out_path, src_path) = resolve_apply_source(run, p_info, events)?;

    if !src_path.exists() && p_info.old_size > 0 {
        anyhow::bail!("Source image for {} ({}) not found.", p_info.name, filename);
    }

    let temp_new = working_dir.join(format!("{}_new.img", p_info.name));
    let ops_started = std::time::Instant::now();
    apply_payload_with_event_progress(
        events,
        StageKind::Apply,
        &p_info.name,
        payload,
        metadata,
        manifest,
        &src_path,
        &temp_new,
        metadata.block_size,
    )?;
    run.ops_seconds += ops_started.elapsed().as_secs_f64();
    let digest_started = std::time::Instant::now();
    verify_applied_partition_digests_with_event_progress(
        events,
        partition_index + 1,
        metadata.partitions.len(),
        &p_info.name,
        PartitionDigestSpec {
            path: &temp_new,
            size: p_info.new_size,
            hash: &p_info.new_hash,
            label: &format!("new partition `{}`", p_info.name),
            size_policy: PartitionSizePolicy::Exact,
        },
        PartitionDigestSpec {
            path: &src_path,
            size: p_info.old_size,
            hash: &p_info.old_hash,
            label: &format!("old partition `{}`", p_info.name),
            size_policy: PartitionSizePolicy::AllowSourceContainer,
        },
    )?;
    run.digest_seconds += digest_started.elapsed().as_secs_f64();
    move_file_across_drives(&temp_new, &out_path)?;
    trim_trailing_zero_padding(&out_path, input.join(&filename).as_path())?;
    Ok(())
}

/// Apply a partition that has a split (chunked) source layout. Returns
/// `true` when the partition was handled here.
fn apply_split_partition<S>(
    run: &mut ApplyRun<'_>,
    ctx: ApplyPayload<'_>,
    partition_index: usize,
    p_info: &dynobox_payload::payload::PayloadPartitionInfo,
    split_fragments: &[SplitFragment],
    events: &mut S,
) -> anyhow::Result<bool>
where
    S: EventSink + ?Sized,
{
    let ApplyPayload {
        payload,
        metadata,
        manifest,
        working_dir,
    } = ctx;
    let input = run.input;
    let out_dir = run.out_dir;

    // Split layouts are honored even when the payload carries no source
    // image. Full OTAs omit `old_partition_info` (`old_size == 0`) and
    // emit only REPLACE operations, so the patcher never opens a source
    // file; the fragment re-split is still required, because writing the
    // dense post-OTA image over `name_1.img` (the previous fallback)
    // leaves the flashing XML pointing at a 24 KB slice of a 512 MB
    // file while `name_2..N.img` keep the pre-OTA bytes.
    if !split_fragments.is_empty() {
        let all_present = split_fragments
            .iter()
            .all(|f| input.join(&f.filename).exists() || out_dir.join(&f.filename).exists());
        if all_present {
            let recon_src = working_dir.join(format!("{}_split_src.img", p_info.name));
            if p_info.old_size > 0 {
                message(
                    events,
                    MessageLevel::Info,
                    format!(
                        "apply {}: reconstructing {} fragments (split source)",
                        p_info.name,
                        split_fragments.len()
                    ),
                );
                let src_base = if split_fragments
                    .iter()
                    .all(|f| out_dir.join(&f.filename).exists())
                {
                    out_dir
                } else {
                    input
                };
                reconstruct_split_source(split_fragments, src_base, p_info.old_size, &recon_src)?;
            } else {
                message(
                    events,
                    MessageLevel::Info,
                    format!(
                        "apply {}: re-splitting into {} fragments (payload carries no source image)",
                        p_info.name,
                        split_fragments.len()
                    ),
                );
            }
            let temp_new = working_dir.join(format!("{}_new.img", p_info.name));
            apply_payload_with_event_progress(
                events,
                StageKind::Apply,
                &p_info.name,
                payload,
                metadata,
                manifest,
                &recon_src,
                &temp_new,
                metadata.block_size,
            )?;
            verify_applied_partition_digests_with_event_progress(
                events,
                partition_index + 1,
                metadata.partitions.len(),
                &p_info.name,
                PartitionDigestSpec {
                    path: &temp_new,
                    size: p_info.new_size,
                    hash: &p_info.new_hash,
                    label: &format!("new partition `{}` (split reconstruction)", p_info.name),
                    size_policy: PartitionSizePolicy::Exact,
                },
                PartitionDigestSpec {
                    path: &recon_src,
                    size: p_info.old_size,
                    hash: &p_info.old_hash,
                    label: &format!("old partition `{}` (split source)", p_info.name),
                    size_policy: PartitionSizePolicy::AllowSourceContainer,
                },
            )?;
            let sector_size = split_fragments[0].sector_size;
            let fragments = if split_layout_covers_image(&temp_new, split_fragments, sector_size)? {
                split_fragments.to_vec()
            } else {
                let retiled = retiled_fragments(split_fragments, p_info.new_size);
                message(
                    events,
                    MessageLevel::Info,
                    format!(
                        "apply {}: vendor chunk layout no longer covers the image; retiling {} chunks across the whole {:.1} MiB partition",
                        p_info.name,
                        retiled.len(),
                        p_info.new_size as f64 / (1024.0 * 1024.0)
                    ),
                );
                let rewritten =
                    rewrite_split_layout_xmls(input, out_dir, split_fragments, &retiled)?;
                if !rewritten.is_empty() {
                    message(
                        events,
                        MessageLevel::Info,
                        format!(
                            "apply {}: rewrote {} flashing XML(s) for the new chunk layout",
                            p_info.name,
                            rewritten.len()
                        ),
                    );
                }
                retiled
            };
            split_new_image_to_fragments(&temp_new, &fragments, out_dir)?;
            if let Some(rebuilt) = regenerate_whole_partition_image(
                &temp_new,
                &fragments,
                &p_info.name,
                p_info.new_size,
                input,
                out_dir,
            )? {
                message(
                    events,
                    MessageLevel::Info,
                    format!("apply {}: rebuilt {}", p_info.name, rebuilt),
                );
            }
            let _ = std::fs::remove_file(&recon_src);
            let _ = std::fs::remove_file(&temp_new);
            return Ok(true);
        }
    }
    Ok(false)
}

/// Resolve the whole-partition source image for `p_info`, unpacking it from
/// super on demand. Returns `(filename, out_path, src_path)`.
fn resolve_apply_source<S>(
    run: &mut ApplyRun<'_>,
    p_info: &dynobox_payload::payload::PayloadPartitionInfo,
    events: &mut S,
) -> anyhow::Result<(String, PathBuf, PathBuf)>
where
    S: EventSink + ?Sized,
{
    let input = run.input;
    let out_dir = run.out_dir;
    let force_unpack = run.force_unpack;
    let auto_unpack_dir = &run.auto_unpack_dir;
    let super_layout = &run.super_layout;

    let candidate_filenames = resolve_partition_source_candidates(&run.catalog, &p_info.name);
    let mut filename = find_existing_filename_in_dir(out_dir, &candidate_filenames)
        .or_else(|| find_existing_filename_in_dir(input, &candidate_filenames))
        .unwrap_or_else(|| {
            candidate_filenames
                .first()
                .cloned()
                .unwrap_or_else(|| format!("{}.img", p_info.name))
        });
    let mut out_path = out_dir.join(&filename);
    let mut src_path = out_dir.join(&filename);
    let cached_dynamic_path = super_layout.as_ref().and_then(|layout| {
        layout
            .find_partition(&p_info.name)
            .map(|_| auto_unpack_dir.join(format!("{}.img", p_info.name)))
    });

    if !src_path.exists() && force_unpack {
        if let Some(cached_path) = &cached_dynamic_path {
            if cached_path.exists() {
                filename = format!("{}.img", p_info.name);
                out_path = out_dir.join(&filename);
                src_path = cached_path.clone();
            }
        }
    }
    if !src_path.exists() {
        src_path = input.join(&filename);
    }

    // The lazy auto-unpack exists only to provide a source image for
    // payload ops that read the old partition. A full OTA carries no
    // source extents (`old_size == 0`) and patches every extent with
    // REPLACE ops, so extracting the partition from super would copy
    // the whole old image and never read it. Keep the extraction for
    // incremental payloads / real source reads.
    if !src_path.exists() && p_info.old_size > 0 {
        if let Some(layout) = super_layout {
            if layout.find_partition(&p_info.name).is_some() {
                let cached_path = cached_dynamic_path.unwrap();
                if !run.auto_unpack_announced {
                    events.emit(ProgressEvent::StageStarted {
                        stage: StageKind::AutoUnpack,
                    });
                    run.auto_unpack_stage_open = true;
                    message(
                        events,
                        MessageLevel::Info,
                        format!("auto_unpack: extracting to {}", auto_unpack_dir.display()),
                    );
                    run.auto_unpack_announced = true;
                }
                if !cached_path.exists() {
                    // Single-partition auto-unpack: total_partitions = 1.
                    // The helper emits its own ItemStarted with the
                    // real partition name, so we no longer need the
                    // pre-emitted placeholder.
                    let unpack_started = std::time::Instant::now();
                    let extracted = extract_partition_images_with_progress_events(
                        events,
                        StageKind::AutoUnpack,
                        layout,
                        auto_unpack_dir,
                        Some(std::slice::from_ref(&p_info.name)),
                        1,
                    )?;
                    run.unpack_seconds += unpack_started.elapsed().as_secs_f64();
                    if let Some(path) = extracted.get(&p_info.name) {
                        filename = format!("{}.img", p_info.name);
                        out_path = out_dir.join(&filename);
                        src_path = path.clone();
                    }
                } else {
                    filename = format!("{}.img", p_info.name);
                    out_path = out_dir.join(&filename);
                    src_path = cached_path;
                }
            }
        }
    }
    Ok((filename, out_path, src_path))
}

fn copy_rawprogram_xml_files(src_dir: &Path, dst_dir: &Path) -> anyhow::Result<()> {
    if let Ok(entries) = std::fs::read_dir(src_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_string(),
                None => continue,
            };
            let lower = name.to_lowercase();
            if lower.starts_with("rawprogram") && lower.ends_with(".xml") {
                let dst = dst_dir.join(&name);
                if !dst.exists() {
                    std::fs::copy(&path, &dst)
                        .with_context(|| format!("copying {} to output", name))?;
                }
            }
        }
    }
    Ok(())
}

/// Parse the super layout from a catalog's `super` partition group, reading
/// chunk files from `dir`. Returns `Ok(None)` when the catalog has no
/// file-bearing `super` group, and `Err` when the group exists but parsing
/// its layout fails. Centralises the
/// `group_for("super") -> records -> parse_super_layout` dance repeated
/// across the unpack / apply / repack / verify stages.
pub(crate) fn load_super_layout(
    catalog: &dynobox_xml::XmlCatalog,
    dir: &Path,
) -> anyhow::Result<Option<dynobox_super::SuperLayout>> {
    let Some(group) = catalog.group_for("super") else {
        return Ok(None);
    };
    let records: Vec<_> = group.records().into_iter().cloned().collect();
    Ok(Some(dynobox_super::parse_super_layout(&records, dir)?))
}

/// Like [`load_super_layout`], but tolerant of chunk records whose files were
/// replaced by standalone partition images (OEM images that name the split
/// chunks after the partitions, then an OTA resizes them). Only the metadata
/// chunk is required; see [`dynobox_super::parse_super_layout_for_repack`].
fn load_super_layout_for_repack(
    catalog: &dynobox_xml::XmlCatalog,
    dir: &Path,
) -> anyhow::Result<Option<dynobox_super::SuperLayout>> {
    let Some(group) = catalog.group_for("super") else {
        return Ok(None);
    };
    let records: Vec<_> = group.records().into_iter().cloned().collect();
    Ok(Some(dynobox_super::parse_super_layout_for_repack(
        &records, dir,
    )?))
}

pub(crate) fn resolve_partition_source_candidates(
    catalog: &dynobox_xml::XmlCatalog,
    partition_name: &str,
) -> Vec<String> {
    if let Some(record) = catalog.find_partition(partition_name) {
        let filename = record.filename.trim();
        if !filename.is_empty() {
            return vec![filename.to_string()];
        }
    }

    PARTITION_IMAGE_EXTENSION_FALLBACK
        .iter()
        .map(|ext| format!("{partition_name}.{ext}"))
        .collect()
}

pub(crate) fn find_existing_filename_in_dir(dir: &Path, candidates: &[String]) -> Option<String> {
    candidates.iter().find_map(|name| {
        if dir.join(name).exists() {
            Some(name.clone())
        } else {
            None
        }
    })
}

#[derive(Debug, Clone)]
pub(crate) struct SplitFragment {
    pub(crate) filename: String,
    /// Absolute flash LBA the fragment starts at (XML `start_sector` units).
    pub(crate) start_sector: u64,
    /// Sector size the XML uses for this partition (bytes).
    pub(crate) sector_size: u64,
    offset: u64,
    size: u64,
}

pub(crate) fn find_split_source_fragments(
    catalog: &dynobox_xml::XmlCatalog,
    partition_name: &str,
) -> Vec<SplitFragment> {
    let normalized = partition_name.to_lowercase();
    let matches: Vec<_> = catalog
        .records()
        .iter()
        .filter(|r| r.base_label().to_lowercase() == normalized)
        .collect();
    if matches.is_empty() {
        return Vec::new();
    }
    let slot_a: Vec<_> = matches
        .iter()
        .copied()
        .filter(|r| r.slot_suffix() == Some("a"))
        .collect();
    let slot_none: Vec<_> = matches
        .iter()
        .copied()
        .filter(|r| r.slot_suffix().is_none())
        .collect();
    let selected = if !slot_a.is_empty() {
        slot_a
    } else if !slot_none.is_empty() {
        slot_none
    } else {
        matches.to_vec()
    };
    // A partition can appear in both the sparse manifest (`rawprogramN.xml`,
    // which may list a single whole-partition file such as `vm-bootsys.img`)
    // and the unsparse manifest (`rawprogram_unsparseN.xml`, which lists the
    // raw `name_1.img..name_N.img` chunks actually present on disk). Blending
    // the two yields a phantom whole-partition fragment whose file does not
    // exist, which makes the caller's `all_present` check fail and silently
    // disables split reconstruction. When unsparse records exist for this
    // partition, they are the authoritative chunk layout — use them alone.
    let unsparse: Vec<_> = selected
        .iter()
        .copied()
        .filter(|r| r.source_xml.to_lowercase().contains("unsparse"))
        .collect();
    let selected = if !unsparse.is_empty() {
        unsparse
    } else {
        selected
    };
    let mut parsed: Vec<(String, u64, u64, u64)> = selected
        .into_iter()
        .filter(|r| !r.filename.trim().is_empty())
        .filter_map(|r| {
            let start = r.start_sector.as_ref()?.parse::<u64>().ok()?;
            let num = r.num_sectors.as_ref()?.parse::<u64>().ok()?;
            let sec_size = r
                .sector_size_bytes
                .as_ref()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(4096);
            Some((r.filename.clone(), start, num, sec_size))
        })
        .collect();
    parsed.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    let mut seen = std::collections::HashSet::new();
    parsed.retain(|(name, start, _, _)| seen.insert((name.clone(), *start)));
    if parsed.len() < 2 {
        return Vec::new();
    }
    let base_sector = parsed.first().map(|(_, s, _, _)| *s).unwrap_or(0);
    parsed
        .into_iter()
        .map(|(name, start, num, sec_size)| SplitFragment {
            filename: name,
            start_sector: start,
            sector_size: sec_size,
            offset: (start - base_sector) * sec_size,
            size: num * sec_size,
        })
        .collect()
}

pub(crate) fn reconstruct_split_source(
    fragments: &[SplitFragment],
    input: &Path,
    partition_size: u64,
    dest: &Path,
) -> anyhow::Result<()> {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};

    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut out = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(dest)
        .with_context(|| format!("creating reconstructed source {}", dest.display()))?;
    out.set_len(partition_size)?;

    for frag in fragments {
        let src_path = input.join(&frag.filename);
        if !src_path.exists() {
            continue;
        }
        let frag_end = frag.offset.saturating_add(frag.size);
        if frag_end > partition_size {
            anyhow::bail!(
                "Split fragment {} extends past partition size ({} > {}).",
                frag.filename,
                frag_end,
                partition_size
            );
        }
        let mut src = File::open(&src_path)
            .with_context(|| format!("opening split fragment {}", src_path.display()))?;
        let src_len = src.metadata()?.len();
        let to_copy = std::cmp::min(src_len, frag.size);
        out.seek(SeekFrom::Start(frag.offset))?;
        let mut buf = vec![0u8; 1024 * 1024];
        let mut remaining = to_copy;
        while remaining > 0 {
            let chunk = std::cmp::min(remaining as usize, buf.len());
            src.read_exact(&mut buf[..chunk])?;
            out.write_all(&buf[..chunk])?;
            remaining -= chunk as u64;
        }
    }
    out.flush()?;
    Ok(())
}

/// Whole-partition filenames that can ship next to a split partition's raw
/// fragments. Mirrors the candidate set `collect_split_fragment_filenames`
/// folds into its skip list, so apply rebuilds exactly the files the resign
/// and verify stages deliberately ignore.
fn whole_partition_candidates(partition_name: &str) -> Vec<String> {
    let base = dynobox_core::ab_slot::base_name(partition_name);
    if base.is_empty() {
        return Vec::new();
    }
    vec![
        format!("{base}.img"),
        format!("{base}.bin"),
        format!("{base}_a.img"),
        format!("{base}_b.img"),
    ]
}

/// Rewrite the combined image that ships alongside a split partition's raw
/// fragments.
///
/// Apply materializes a split source as fragments only, so the vendor's
/// whole-partition file was never rebuilt and `--complete` carried the
/// pre-OTA copy into the output, where it misrepresents the partition to
/// anything reading it instead of the fragments. The fragment layout is the
/// mapped-region set of the vendor sparse image, so the gaps between
/// fragments are exactly its DONT_CARE ranges.
///
/// Returns the rewritten file name, or `None` when the input ships no such
/// combined image.
fn regenerate_whole_partition_image(
    new_image: &Path,
    fragments: &[SplitFragment],
    partition_name: &str,
    total_size: u64,
    input: &Path,
    out_dir: &Path,
) -> anyhow::Result<Option<String>> {
    use std::io::{Read, Seek, SeekFrom};

    let Some(file_name) = whole_partition_candidates(partition_name)
        .into_iter()
        .find(|name| input.join(name).is_file())
    else {
        return Ok(None);
    };

    let src_path = input.join(&file_name);
    let (is_sparse, block_size) = {
        let handler = avbtool_rs::sparse::ImageHandler::open(&src_path, true)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", src_path.display()))?;
        (handler.is_sparse(), handler.block_size())
    };

    std::fs::create_dir_all(out_dir)?;
    let dst_path = out_dir.join(&file_name);
    if !is_sparse {
        std::fs::copy(new_image, &dst_path)
            .with_context(|| format!("rewriting {}", dst_path.display()))?;
        return Ok(Some(file_name));
    }

    let mut ordered: Vec<&SplitFragment> = fragments.iter().collect();
    ordered.sort_by_key(|frag| frag.offset);

    let mut image =
        avbtool_rs::sparse::SparseImage::new(block_size).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut src = std::fs::File::open(new_image)
        .with_context(|| format!("opening new image {}", new_image.display()))?;
    let mut cursor = 0u64;
    for frag in ordered {
        if frag.offset < cursor {
            anyhow::bail!(
                "Split fragments for `{partition_name}` overlap at offset {}.",
                frag.offset
            );
        }
        if frag.offset > cursor {
            image
                .append_dont_care(frag.offset - cursor)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        let size = usize::try_from(frag.size).map_err(|_| {
            anyhow::anyhow!(
                "Split fragment {} exceeds addressable memory.",
                frag.filename
            )
        })?;
        let mut data = vec![0u8; size];
        src.seek(SeekFrom::Start(frag.offset))?;
        src.read_exact(&mut data)?;
        image
            .append_raw(&data, true)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        cursor = frag.offset.saturating_add(frag.size);
    }
    if cursor < total_size {
        image
            .append_dont_care(total_size - cursor)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }

    let out = std::fs::File::create(&dst_path)
        .with_context(|| format!("creating {}", dst_path.display()))?;
    avbtool_rs::sparse::write_sparse_image(&image, std::io::BufWriter::new(out))
        .map_err(|e| anyhow::anyhow!("writing {}: {e}", dst_path.display()))?;
    Ok(Some(file_name))
}

/// True when every non-zero block of `image` starts inside one of the vendor
/// fragment ranges. The vendor split layout is content-derived (it ships only
/// the image's mapped, non-zero regions), so a release that grows a partition's
/// data leaves content outside the old ranges; re-splitting into those ranges
/// would silently drop it and break the partition's dm-verity root.
fn split_layout_covers_image(
    image: &Path,
    fragments: &[SplitFragment],
    block: u64,
) -> anyhow::Result<bool> {
    use std::io::Read;

    let mut ranges: Vec<(u64, u64)> = fragments
        .iter()
        .map(|f| (f.offset, f.offset.saturating_add(f.size)))
        .collect();
    ranges.sort_unstable();

    let mut file =
        std::fs::File::open(image).with_context(|| format!("opening {}", image.display()))?;
    let mut buf = vec![0u8; block as usize];
    let mut pos = 0u64;
    let mut cursor = 0usize;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().any(|byte| *byte != 0) {
            while cursor < ranges.len() && ranges[cursor].1 <= pos {
                cursor += 1;
            }
            let covered = cursor < ranges.len() && ranges[cursor].0 <= pos;
            if !covered {
                return Ok(false);
            }
        }
        pos += n as u64;
    }
    Ok(true)
}

/// Re-tile the vendor chunk slots so they cover the whole post-OTA image.
///
/// The vendor ships only mapped (non-zero) regions, so a release that grows a
/// partition's data leaves content outside the old ranges. Re-deriving just the
/// non-zero runs of the new image is not enough either: the device still holds
/// the previous release's bytes wherever the new image is zero, and those stale
/// bytes break the partition's dm-verity root. Spreading the image across the
/// existing chunk count and names covers every byte, keeps the flashing XML
/// shape, and leaves no unreferenced chunk files behind.
fn retiled_fragments(fragments: &[SplitFragment], image_size: u64) -> Vec<SplitFragment> {
    let Some(first) = fragments.first() else {
        return Vec::new();
    };
    let sector = first.sector_size.max(1);
    let slots = fragments.len() as u64;
    let per_slot = image_size.div_ceil(slots).div_ceil(sector) * sector;
    let mut out = Vec::new();
    let mut offset = 0u64;
    for template in fragments {
        if offset >= image_size {
            break;
        }
        let size = per_slot.min(image_size - offset);
        out.push(SplitFragment {
            filename: template.filename.clone(),
            start_sector: first.start_sector + offset / sector,
            sector_size: sector,
            offset,
            size,
        });
        offset += size;
    }
    out
}

/// Replace one attribute's value in a single-line `<program ...>` element.
/// Keys are matched case-insensitively and only when already present.
fn set_xml_attr(line: &str, key: &str, value: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let needle = format!(" {}=\"", key.to_ascii_lowercase());
    let Some(at) = lower.find(&needle) else {
        return line.to_string();
    };
    let value_start = at + needle.len();
    let Some(value_len) = line[value_start..].find('"') else {
        return line.to_string();
    };
    let value_end = value_start + value_len;
    let mut out = String::with_capacity(line.len() + value.len());
    out.push_str(&line[..value_start]);
    out.push_str(value);
    out.push_str(&line[value_end..]);
    out
}

fn split_program_line(template: &str, fragment: &SplitFragment) -> String {
    let sectors = fragment.size.div_ceil(fragment.sector_size);
    let kb = format!("{:.1}", fragment.size as f64 / 1024.0);
    let mut line = set_xml_attr(template, "filename", &fragment.filename);
    line = set_xml_attr(&line, "start_sector", &fragment.start_sector.to_string());
    line = set_xml_attr(&line, "num_partition_sectors", &sectors.to_string());
    line = set_xml_attr(&line, "size_in_KB", &kb);
    line = set_xml_attr(&line, "size_in_kb", &kb);
    line = set_xml_attr(
        &line,
        "start_byte_hex",
        &format!("0x{:x}", fragment.start_sector * fragment.sector_size),
    );
    line
}

/// Rewrite the flashing XML entries that reference the old chunk files into the
/// derived layout. The rewritten copies land in `out_dir`; the later
/// `--complete` pass only materializes files that are missing, so it leaves
/// them alone.
fn rewrite_split_layout_xmls(
    input: &Path,
    out_dir: &Path,
    old_fragments: &[SplitFragment],
    new_fragments: &[SplitFragment],
) -> anyhow::Result<Vec<String>> {
    use std::collections::HashSet;

    let old_names: HashSet<String> = old_fragments
        .iter()
        .map(|f| format!("filename=\"{}\"", f.filename))
        .collect();
    let mut rewritten = Vec::new();
    for entry in std::fs::read_dir(input)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name();
        let lower = name.to_string_lossy().to_ascii_lowercase();
        if !(lower.starts_with("rawprogram") && lower.ends_with(".xml")) {
            continue;
        }
        let content = std::fs::read_to_string(&path)?;
        if !old_names.iter().any(|n| content.contains(n)) {
            continue;
        }
        let mut out = String::new();
        let mut replaced = false;
        for line in content.lines() {
            let is_chunk_line =
                line.contains("<program") && old_names.iter().any(|n| line.contains(n.as_str()));
            if is_chunk_line {
                if !replaced {
                    for fragment in new_fragments {
                        out.push_str(&split_program_line(line, fragment));
                        out.push('\n');
                    }
                    replaced = true;
                }
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        if replaced {
            std::fs::write(out_dir.join(&name), out)?;
            rewritten.push(name.to_string_lossy().into_owned());
        }
    }
    Ok(rewritten)
}

fn split_new_image_to_fragments(
    new_image: &Path,
    fragments: &[SplitFragment],
    out_dir: &Path,
) -> anyhow::Result<()> {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};

    std::fs::create_dir_all(out_dir)?;
    let mut src = File::open(new_image)
        .with_context(|| format!("opening new image {}", new_image.display()))?;
    let src_len = src.metadata()?.len();

    for frag in fragments {
        let frag_end = frag.offset.saturating_add(frag.size);
        if frag_end > src_len {
            anyhow::bail!(
                "Split fragment {} range {}..{} exceeds new image size {}.",
                frag.filename,
                frag.offset,
                frag_end,
                src_len
            );
        }
        let dst_path = out_dir.join(&frag.filename);
        let mut dst = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&dst_path)
            .with_context(|| format!("creating fragment output {}", dst_path.display()))?;
        src.seek(SeekFrom::Start(frag.offset))?;
        let mut buf = vec![0u8; 1024 * 1024];
        let mut remaining = frag.size;
        while remaining > 0 {
            let chunk = std::cmp::min(remaining as usize, buf.len());
            src.read_exact(&mut buf[..chunk])?;
            dst.write_all(&buf[..chunk])?;
            remaining -= chunk as u64;
        }
        dst.flush()?;
    }
    Ok(())
}

fn trim_trailing_zero_padding(out_path: &Path, input_file: &Path) -> anyhow::Result<()> {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom};

    if !input_file.exists() {
        return Ok(());
    }
    let target_len = std::fs::metadata(input_file)?.len();
    let out_meta = std::fs::metadata(out_path)?;
    if target_len >= out_meta.len() {
        return Ok(());
    }
    let mut f = File::open(out_path)?;
    f.seek(SeekFrom::Start(target_len))?;
    let mut remaining = out_meta.len() - target_len;
    let mut buf = vec![0u8; 1024 * 1024];
    while remaining > 0 {
        let chunk = std::cmp::min(remaining as usize, buf.len());
        f.read_exact(&mut buf[..chunk])?;
        if buf[..chunk].iter().any(|b| *b != 0) {
            return Ok(());
        }
        remaining -= chunk as u64;
    }
    drop(f);
    let writer = OpenOptions::new().write(true).open(out_path)?;
    writer.set_len(target_len)?;
    Ok(())
}

const ROLLBACK_TARGETS: &[&str] = &["boot.img", "vbmeta_system.img"];

/// Find the vbmeta image in `out_dir` that carries the Hashtree descriptor
/// for `partition_name` (e.g. `vbmeta_system.img` for `system`). Returns the
/// first match. Used to propagate a regenerated verity root digest into the
/// signed vbmeta the bootloader actually checks.
///
/// I/O and descriptor-parse errors are propagated. True absence of an owning
/// vbmeta (directory has no matching `vbmeta*.img`, or none carry the
/// partition's Hashtree descriptor) is `Ok(None)`.
fn find_owning_vbmeta(out_dir: &Path, partition_name: &str) -> anyhow::Result<Option<PathBuf>> {
    let entries = std::fs::read_dir(out_dir).with_context(|| {
        format!(
            "failed to enumerate directory `{}` while looking for owning vbmeta of `{partition_name}`",
            out_dir.display()
        )
    })?;
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "failed to read directory entry under `{}` while looking for owning vbmeta of `{partition_name}`",
                out_dir.display()
            )
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        if !(lower.starts_with("vbmeta") && lower.ends_with(".img")) {
            continue;
        }
        match read_hashtree_params(&path, partition_name) {
            Ok(Some(_)) => return Ok(Some(path)),
            Ok(None) => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed reading hashtree params for `{partition_name}` from {}",
                        path.display()
                    )
                });
            }
        }
    }
    Ok(None)
}

/// Regenerate the dm-verity hash tree for one modified partition and propagate
/// the new root digest to the unsigned partition footer. A signed owning
/// VBMeta patch is returned to the caller so it can verify/re-sign the original
/// image before changing descriptor bytes. Returns `None` when the partition
/// carries no Hashtree descriptor (not verity-protected).
///
/// Called once per dirty partition after all mutating ops (SPL / fuck-lgsi /
/// debloat) have run, so a partition touched by several ops is walked a single
/// time instead of once per op.
#[derive(Debug)]
struct PendingVbmetaHashtreePatch {
    image_name: String,
    partition_name: String,
    root_digest: Vec<u8>,
}

#[derive(Debug)]
struct FinalizedPartitionVerity {
    old_hex: String,
    new_hex: String,
    pending_vbmeta_patch: Option<PendingVbmetaHashtreePatch>,
}

fn finalize_partition_verity<S>(
    events: &mut S,
    out_dir: &Path,
    partition_name: &str,
    image_path: &Path,
) -> anyhow::Result<Option<FinalizedPartitionVerity>>
where
    S: EventSink + ?Sized,
{
    let img_label = image_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(partition_name)
        .to_string();
    let owning_vbmeta = find_owning_vbmeta(out_dir, partition_name)?;
    // Descriptor source: the partition's own footer, or (footerless layouts)
    // the owning vbmeta. Propagate parse/IO errors instead of swallowing them
    // via `.ok()` so a corrupt vbmeta cannot silently skip verity regen.
    let params_source = match read_hashtree_params(image_path, partition_name)
        .with_context(|| {
            format!(
                "failed reading hashtree params for `{partition_name}` from {}",
                image_path.display()
            )
        })? {
        Some(params) => Some((params, true)),
        None => match &owning_vbmeta {
            Some(vb) => read_hashtree_params(vb, partition_name)
                .with_context(|| {
                    format!(
                        "failed reading hashtree params for `{partition_name}` from owning vbmeta {}",
                        vb.display()
                    )
                })?
                .map(|params| (params, false)),
            None => None,
        },
    };
    let Some((params, from_footer)) = params_source else {
        return Ok(None);
    };

    let old_hex = crate::avb_descriptor::hex_encode(&params.root_digest);
    let new_digest = run_with_verity_progress(
        events,
        &format!("{img_label} verity regen"),
        image_path,
        partition_name,
        |progress| {
            crate::avb_descriptor::regenerate_hashtree_with_progress(image_path, &params, progress)
        },
    )?;
    if from_footer {
        // The partition footer descriptor is patched in place. These footers
        // are algorithm NONE (no signature over the descriptor), so they need
        // no resign — and adding them to the resign list would be wrong when
        // `--rollback` narrowed it, since the rollback override would be
        // applied to (and post-checked against) an unsigned image.
        crate::avb_descriptor::patch_hashtree_root_digest(image_path, partition_name, &new_digest)?;
    }
    // A signed owning VBMeta cannot be patched until avbtool-rs 0.2 has
    // verified and re-signed its original bytes. Return the semantic patch to
    // the caller, which prepares the image before applying it.
    let pending_vbmeta_patch = owning_vbmeta
        .as_ref()
        .and_then(|vbmeta| vbmeta.file_name().and_then(|name| name.to_str()))
        .map(|image_name| PendingVbmetaHashtreePatch {
            image_name: image_name.to_string(),
            partition_name: partition_name.to_string(),
            root_digest: new_digest.clone(),
        });
    let new_hex = crate::avb_descriptor::hex_encode(&new_digest);
    message(
        events,
        MessageLevel::Info,
        format!(
            "resign {img_label}: dm-verity root digest {} -> {}",
            &old_hex[..16.min(old_hex.len())],
            &new_hex[..16.min(new_hex.len())]
        ),
    );
    Ok(Some(FinalizedPartitionVerity {
        old_hex,
        new_hex,
        pending_vbmeta_patch,
    }))
}

/// Copy a non-interactive feature input into its stable output artifact path.
fn retain_configured_input(
    source: &Path,
    output_dir: &Path,
    output_name: &str,
) -> anyhow::Result<PathBuf> {
    let destination = output_dir.join(output_name);
    if source == destination {
        return Ok(destination);
    }
    std::fs::copy(source, &destination).with_context(|| {
        format!(
            "copying configured input {} to {}",
            source.display(),
            destination.display()
        )
    })?;
    Ok(destination)
}

/// `--debloat`: scan the unpacked super partitions in `out_dir`, write a
/// temporary `blobs.txt` catalog and `debloat.txt`, then hide the requested
/// dirents. Configured input is retained as `debloat.txt`; the generated
/// catalog is removed once the removal list has been read.
fn run_debloat<S>(
    out_dir: &Path,
    mode: &crate::debloat::DebloatMode,
    events: &mut S,
    local_inode_cache: &mut LocalInodeCache,
    dirty_partitions: &mut BTreeMap<String, PathBuf>,
    report: &mut PipelineReport,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    let configured_list = match mode {
        crate::debloat::DebloatMode::ListFile(path) => {
            Some(retain_configured_input(path, out_dir, DEBLOAT_LIST_NAME)?)
        }
        crate::debloat::DebloatMode::Interactive => None,
    };

    // 1. Scan every ext4 partition image in the output dir.
    let mut blob_lines: Vec<String> = Vec::new();
    // Names of partitions we actually scanned. Removal-list stems are matched
    // against this set so a crafted `debloat.txt` line cannot make us open an
    // image outside `out_dir` (path traversal / absolute stem).
    let mut scanned_stems: std::collections::HashSet<String> = std::collections::HashSet::new();
    let entries = std::fs::read_dir(out_dir)
        .with_context(|| format!("reading {} for debloat scan", out_dir.display()))?;
    let mut img_paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|x| x.to_str()) == Some("img"))
        .collect();
    img_paths.sort();
    for path in &img_paths {
        let stem = match path.file_stem().and_then(|s| s.to_str()) {
            Some(s) => s,
            None => continue,
        };
        match crate::debloat::list_partition_paths(path) {
            Ok(paths) => {
                scanned_stems.insert(stem.to_string());
                for p in paths {
                    blob_lines.push(format!("{stem}:{p}"));
                }
            }
            // Not a supported ext4 image (boot/vbmeta/erofs/super chunk): skip.
            Err(_) => continue,
        }
    }
    let scanned = scanned_stems.len();

    if scanned == 0 {
        message(
            events,
            MessageLevel::Warning,
            "debloat: no supported ext4 partitions; skipped".to_string(),
        );
        return Ok(());
    }

    // Always write blobs.txt so the user can see what is removable.
    let blobs_path = out_dir.join(DEBLOAT_BLOBS_NAME);
    std::fs::write(&blobs_path, format!("{}\n", blob_lines.join("\n")))
        .with_context(|| format!("writing {}", blobs_path.display()))?;
    message(
        events,
        MessageLevel::Info,
        format!(
            "debloat: {} written ({} paths, {} partitions)",
            blobs_path.display(),
            blob_lines.len(),
            scanned
        ),
    );

    // 2. Resolve the removal list, either from a caller-provided file
    //    (non-interactive) or by prompting the user to edit debloat.txt.
    let content = match mode {
        crate::debloat::DebloatMode::ListFile(_) => {
            let path = configured_list.as_ref().ok_or_else(|| {
                anyhow::anyhow!("configured debloat list was not retained in the output")
            })?;
            std::fs::read_to_string(path)
                .with_context(|| format!("reading debloat list file {}", path.display()))?
        }
        crate::debloat::DebloatMode::Interactive => {
            let debloat_path = out_dir.join(DEBLOAT_LIST_NAME);
            if !debloat_path.exists() {
                std::fs::write(
                    &debloat_path,
                    "# One path per line, format: partition:/absolute/path\n\
                     # e.g.  system:/system/app/Bloatware\n\
                     # Lines starting with # are ignored; invalid paths are ignored.\n",
                )
                .with_context(|| format!("writing {}", debloat_path.display()))?;
            }
            let prompt = Prompt::Continue {
                details: vec![format!(
                    "Edit {}, then press Enter to continue (leave it empty to skip).",
                    debloat_path.display()
                )],
                reveal: None,
            };
            if events.prompt(&prompt) == PromptReply::Unavailable {
                message(
                    events,
                    MessageLevel::Info,
                    "debloat: non-interactive; using debloat.txt as-is".to_string(),
                );
            }
            std::fs::read_to_string(&debloat_path).unwrap_or_default()
        }
    };
    std::fs::remove_file(&blobs_path)
        .with_context(|| format!("removing temporary {}", blobs_path.display()))?;

    // 3. Parse the removal list into partition -> paths.
    let mut targets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((stem, path)) = line.split_once(':') else {
            message(
                events,
                MessageLevel::Warning,
                format!("debloat: malformed entry {line}; expected partition:/path"),
            );
            continue;
        };
        let stem = stem.trim();
        let path = path.trim();
        if stem.is_empty() || path.is_empty() {
            continue;
        }
        targets
            .entry(stem.to_string())
            .or_default()
            .push(path.to_string());
    }

    if targets.is_empty() {
        message(
            events,
            MessageLevel::Info,
            "debloat: no valid entries in debloat.txt; nothing removed".to_string(),
        );
        return Ok(());
    }

    // 4. Apply hides per partition, then regenerate verity + propagate.
    let mut records: Vec<ReportDebloatPartition> = Vec::new();
    for (stem, paths) in targets {
        // Only operate on partitions we actually scanned in `out_dir`. This
        // rejects crafted stems (`../input/system`, absolute paths) that would
        // otherwise make `out_dir.join(..)` escape the output directory.
        if !scanned_stems.contains(&stem) {
            message(
                events,
                MessageLevel::Warning,
                format!("debloat: partition {stem} not scanned; skipped its entries"),
            );
            continue;
        }
        let img_name = format!("{stem}.img");
        let img_path = out_dir.join(&img_name);
        if !img_path.exists() {
            message(
                events,
                MessageLevel::Warning,
                format!("debloat: {img_name} not found; skipped its entries"),
            );
            continue;
        }
        // Break any hard-link to the input before mutating.
        ensure_images_local(local_inode_cache, out_dir, &[img_name.as_str()])?;

        let mut removed = 0usize;
        let mut not_found = 0usize;
        for path in &paths {
            match crate::debloat::hide_path(&img_path, path)? {
                crate::debloat::HideOutcome::Removed => removed += 1,
                crate::debloat::HideOutcome::NotFound => {
                    not_found += 1;
                    message(
                        events,
                        MessageLevel::Warning,
                        format!("debloat: {stem}:{path} not found; skipped"),
                    );
                }
            }
        }
        message(
            events,
            MessageLevel::Info,
            format!("debloat {stem}: {removed} hidden, {not_found} missing"),
        );
        if removed == 0 {
            continue;
        }

        // The partition image was mutated: mark it dirty so the resign stage
        // regenerates its dm-verity hash tree once (coalesced with any other
        // op that touched the same partition). Report digests are back-filled
        // after that single regen. Empty digests here mean "not verity
        // protected"; the deferred pass leaves them empty if so.
        dirty_partitions.insert(stem.clone(), img_path.clone());
        records.push(ReportDebloatPartition {
            partition: stem.clone(),
            removed,
            not_found,
            old_root_digest: String::new(),
            new_root_digest: String::new(),
        });
    }

    if !records.is_empty() {
        report.debloat = Some(ReportDebloatRecord {
            partitions: records,
        });
    }
    Ok(())
}

/// `--add-overlay`: insert static RRO APKs into `vendor.img:/overlay/`
/// (creating the directory when needed).
///
/// The APK bytes are written into freshly allocated inodes, data blocks and
/// directory entries (no mount); the partition is then marked dirty so the
/// deferred pass regenerates its dm-verity hash tree once (coalesced with any
/// other op that touched product.img) and back-fills the report digests.
fn run_add_overlay<S>(
    out_dir: &Path,
    apks: &[PathBuf],
    events: &mut S,
    local_inode_cache: &mut LocalInodeCache,
    dirty_partitions: &mut BTreeMap<String, PathBuf>,
    report: &mut PipelineReport,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    use sha2::{Digest, Sha256};

    const PARTITION: &str = "vendor";
    let img_name = format!("{PARTITION}.img");
    let img_path = out_dir.join(&img_name);
    if !img_path.exists() {
        message(
            events,
            MessageLevel::Warning,
            format!("overlay: {img_name} not found; skipped"),
        );
        return Ok(());
    }

    // Read and validate every payload before the image is touched.
    let mut payloads: Vec<(String, Vec<u8>)> = Vec::with_capacity(apks.len());
    for path in apks {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading overlay APK {}", path.display()))?;
        if !bytes.starts_with(b"PK\x03\x04") {
            anyhow::bail!("--add-overlay: `{}` is not a zip/apk file", path.display());
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .with_context(|| {
                format!(
                    "--add-overlay: `{}` has no usable file name",
                    path.display()
                )
            })?
            .to_string();
        if payloads.iter().any(|(existing, _)| existing == &name) {
            anyhow::bail!("--add-overlay: duplicate file name `{name}` in the overlay list");
        }
        payloads.push((name, bytes));
    }

    // Break any hard-link to the input before mutating.
    ensure_images_local(local_inode_cache, out_dir, &[img_name.as_str()])?;

    let files: Vec<crate::add_overlay::OverlayFile<'_>> = payloads
        .iter()
        .map(|(name, bytes)| crate::add_overlay::OverlayFile { name, bytes })
        .collect();
    let inserted = crate::add_overlay::insert_files(
        &img_path,
        crate::add_overlay::DEFAULT_OVERLAY_DIR,
        &files,
    )
    .with_context(|| format!("inserting overlays into {img_name}"))?;

    let mut records = Vec::with_capacity(inserted.len());
    for item in &inserted {
        let (_, bytes) = payloads
            .iter()
            .find(|(name, _)| name == &item.name)
            .ok_or_else(|| anyhow::anyhow!("--add-overlay: lost payload for `{}`", item.name))?;
        message(
            events,
            MessageLevel::Info,
            format!("overlay: +{} ({} B)", item.name, item.size),
        );
        records.push(ReportOverlayFileRecord {
            name: item.name.clone(),
            size: item.size,
            sha256: crate::avb_descriptor::hex_encode(&Sha256::digest(bytes)),
            inode: item.inode,
            blocks: item.blocks,
        });
    }

    if records.is_empty() {
        return Ok(());
    }
    // The partition image was mutated: mark it dirty so the resign stage
    // regenerates its dm-verity hash tree once. Report digests are back-filled
    // after that single regen.
    dirty_partitions.insert(PARTITION.to_string(), img_path.clone());
    report.overlay = Some(ReportOverlayRecord {
        partition: PARTITION.to_string(),
        files: records,
        old_root_digest: String::new(),
        new_root_digest: String::new(),
    });
    Ok(())
}

/// `--add-spoof`: install the preload into `system.img` - the `libspoof.so`
/// library, the per-app config generated from the JSON list, and the
/// `libspoof.so` `DT_NEEDED` entry in `system/bin/app_process64` and
/// `system/bin/bootanimation`. Legacy `LD_PRELOAD` lines in the 64-bit zygote
/// service are removed because the secure-exec linker ignores them. The
/// deferred verity pass regenerates system.img once and the resign loop
/// re-signs vbmeta_system.img.
fn run_add_spoof<S>(
    out_dir: &Path,
    json_path: &Path,
    events: &mut S,
    local_inode_cache: &mut LocalInodeCache,
    dirty_partitions: &mut BTreeMap<String, PathBuf>,
    images: &mut Vec<PathBuf>,
    report: &mut PipelineReport,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    use crate::add_spoof::{AppProcessPatchOutcome, SPOOF_NAME, SPOOF_PATH, apply, load, load_lib};
    use crate::zygote::{InitPatchOutcome, LIB_NAME, LIB_PATH};

    let payload = load(json_path)?;
    let lib = load_lib(json_path)?;

    require_images_exist("--add-spoof", out_dir, &["system.img", "vbmeta_system.img"])?;
    ensure_images_local(local_inode_cache, out_dir, &["system.img"])?;
    let img_path = out_dir.join("system.img");
    let result = apply(&img_path, &payload, &lib)?;

    for skipped in &result.skipped {
        message(events, MessageLevel::Info, format!("spoof: {skipped}"));
    }
    if result.inserted.is_empty()
        && result.init.outcome == InitPatchOutcome::AlreadyClean
        && result
            .executables
            .iter()
            .all(|entry| entry.outcome == AppProcessPatchOutcome::AlreadyPatched)
    {
        message(
            events,
            MessageLevel::Info,
            "spoof: payload, loader dependencies and init cleanup already present; nothing to do"
                .to_string(),
        );
        return Ok(());
    }

    let mut files = Vec::with_capacity(result.inserted.len());
    for item in &result.inserted {
        let (path, bytes): (&str, &[u8]) = match item.name.as_str() {
            LIB_NAME => (LIB_PATH, lib.as_slice()),
            SPOOF_NAME => (SPOOF_PATH, payload.config.as_slice()),
            other => anyhow::bail!("--add-spoof: unexpected inserted file `{other}`"),
        };
        message(
            events,
            MessageLevel::Info,
            format!("spoof: +{path} ({} B)", item.size),
        );
        files.push(ReportSpoofFileRecord {
            path: path.to_string(),
            size: item.size,
            sha256: crate::avb_descriptor::hex_encode(&Sha256::digest(bytes)),
            inode: item.inode,
            blocks: item.blocks,
        });
    }

    for executable in &result.executables {
        match executable.outcome {
            AppProcessPatchOutcome::Patched => message(
                events,
                MessageLevel::Info,
                format!("spoof: added {LIB_NAME} to {} (DT_NEEDED)", executable.path),
            ),
            AppProcessPatchOutcome::AlreadyPatched => message(
                events,
                MessageLevel::Info,
                format!("spoof: {} already depends on {LIB_NAME}", executable.path),
            ),
        }
    }

    match result.init.outcome {
        InitPatchOutcome::PreloadRemoved => message(
            events,
            MessageLevel::Info,
            format!("spoof: removed legacy LD_PRELOAD from {}", result.init.path),
        ),
        InitPatchOutcome::AlreadyClean => message(
            events,
            MessageLevel::Info,
            format!("spoof: {} has no legacy LD_PRELOAD", result.init.path),
        ),
    }

    dirty_partitions.insert("system".to_string(), img_path);
    ensure_image_in_resign_list(images, out_dir, "vbmeta_system.img");
    report.spoof = Some(ReportSpoofRecord {
        partition: "system".to_string(),
        files,
        apps: payload.apps,
        props: payload.props,
        loaders: result
            .executables
            .iter()
            .map(|entry| ReportSpoofLoaderRecord {
                path: entry.path.clone(),
                outcome: entry.outcome.label().to_string(),
            })
            .collect(),
        init_path: result.init.path,
        init_outcome: result.init.outcome.label().to_string(),
        old_root_digest: String::new(),
        new_root_digest: String::new(),
    });
    Ok(())
}

fn run_resign_stage<S>(
    input: &Path,
    out_dir: &Path,
    config: &ResignConfig,
    events: &mut S,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    run_resign_stage_impl(input, out_dir, config, events, false)
}

/// [`run_resign_stage`] with a choice of how the input is staged.
///
/// `move_inputs` is set by the apply pipeline, whose resign input is a
/// temporary stage directory: renaming its files leaves private inodes and
/// skips a full-partition copy that the user's input must otherwise pay for.
fn run_resign_stage_impl<S>(
    input: &Path,
    out_dir: &Path,
    config: &ResignConfig,
    events: &mut S,
    move_inputs: bool,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    events.emit(ProgressEvent::StageStarted {
        stage: StageKind::Resign,
    });
    let resign_started = std::time::Instant::now();

    let mut report = PipelineReport::new("resign", out_dir);

    validate_resign_spl_formats(config)?;

    recreate_dir_safe(out_dir, &[input])?;

    let all_images = collect_resignable_images(input)?;
    // Capture the OEM/OTA key before a prepared VBMeta is re-signed with the
    // replacement key. The final warning must describe the real key change.
    let original_key_pubkey_sha1 = all_images
        .iter()
        .find_map(|path| read_image_pubkey_sha1(path).ok().flatten());

    let moved_private_paths = stage_resign_inputs(input, out_dir, move_inputs, events)?;

    let (effective_rollback, images) =
        resolve_resign_rollback(input, config, all_images, &mut report, events)?;

    let mut local_inode_cache = LocalInodeCache::default();
    for path in moved_private_paths {
        local_inode_cache.seen.insert(path);
    }
    let mut run = ResignRun {
        out_dir,
        config,
        effective_rollback,
        report,
        images,
        local_inode_cache,
        prepared_vbmeta: BTreeMap::new(),
        dirty_partitions: BTreeMap::new(),
        feature_times: Vec::new(),
        feature_mark: std::time::Instant::now(),
    };

    let (vendor_spl_applied, system_spl_applied) = resign_ext_spl(&mut run, events)?;
    run.mark_feature("spl");

    if let Some(lgsi_mode) = config.fuck_lgsi.as_ref() {
        resign_fuck_lgsi(&mut run, lgsi_mode, events)?;
    }
    run.mark_feature("lgsi");

    if let Some(debloat_mode) = config.debloat.as_ref() {
        run_debloat(
            out_dir,
            debloat_mode,
            events,
            &mut run.local_inode_cache,
            &mut run.dirty_partitions,
            &mut run.report,
        )?;
    }
    run.mark_feature("debloat");

    if !config.add_overlay.is_empty() {
        run_add_overlay(
            out_dir,
            &config.add_overlay,
            events,
            &mut run.local_inode_cache,
            &mut run.dirty_partitions,
            &mut run.report,
        )?;
    }
    run.mark_feature("overlay");

    if let Some(json_path) = config.add_spoof.as_deref() {
        run_add_spoof(
            out_dir,
            json_path,
            events,
            &mut run.local_inode_cache,
            &mut run.dirty_partitions,
            &mut run.images,
            &mut run.report,
        )?;
    }
    run.mark_feature("spoof");

    // --plus: apply external `.dbp` patches to files inside the partition
    // images. Mutation-only here; each touched partition's dm-verity is
    // regenerated once by the deferred pass below (coalesced with any
    // --system-spl / --fuck-lgsi / --debloat edits) and its owning vbmeta
    // re-signed by the resign loop.
    if !config.plus.is_empty() {
        resign_plus(&mut run, events)?;
    }
    run.mark_feature("plus");

    resign_deferred_verity(&mut run, events)?;
    run.mark_feature("verity");

    if let Some(new_spl) = config.boot_spl.as_deref() {
        prepare_resign_boot_spl(&mut run, input, new_spl)?;
    }

    // Detect a key change between the OEM signing key already on the
    // partitions and the key the resign loop is about to substitute in.
    // The bootloader (e.g. abl.elf on TB322 / SDM-class devices) only
    // verifies signatures against keys it was built with; a key change
    // therefore usually requires also flashing an abl.elf that accepts
    // the new key, otherwise the device refuses to boot. Capture both
    // sha1s now so we can emit a single warning at the end of the
    // resign stage without having to revisit every image.
    let new_key_pubkey_sha1 = avbtool_rs::crypto::load_key_from_spec(&config.key)
        .ok()
        .map(|k| k.public_key_sha1());

    let (resigned_count, skipped_unsigned_count) =
        resign_images(&mut run, &vendor_spl_applied, &system_spl_applied, events)?;
    run.feature_times
        .push(("sign".to_string(), run.feature_mark.elapsed().as_secs_f64()));

    finish_resign_report(
        &mut run,
        resigned_count,
        skipped_unsigned_count,
        original_key_pubkey_sha1,
        new_key_pubkey_sha1,
        events,
    )?;

    message(
        events,
        MessageLevel::Info,
        format!("resign: {:.1}s", resign_started.elapsed().as_secs_f64()),
    );
    events.emit(ProgressEvent::StageCompleted {
        stage: StageKind::Resign,
    });
    Ok(())
}

/// Resign-stage state shared by the feature steps of
/// [`run_resign_stage_impl`], built once the input is staged and the
/// rollback override is resolved.
struct ResignRun<'a> {
    out_dir: &'a Path,
    config: &'a ResignConfig,
    effective_rollback: Option<u64>,
    report: PipelineReport,
    images: Vec<PathBuf>,
    local_inode_cache: LocalInodeCache,
    prepared_vbmeta: BTreeMap<String, PreparedVbmetaResign>,
    // Partitions whose ext4 data was mutated by SPL / fuck-lgsi / debloat.
    // dm-verity is regenerated for each exactly once, after all mutating ops,
    // instead of once per op — see the deferred pass below. Maps the AVB
    // partition name (e.g. "system") to its image path in `out_dir`.
    dirty_partitions: BTreeMap<String, PathBuf>,
    // Per-feature wall-clock timings, reported once at the end of the stage so
    // a multi-minute resign can be attributed to a concrete feature block.
    feature_times: Vec<(String, f64)>,
    feature_mark: std::time::Instant,
}

impl ResignRun<'_> {
    /// Record the time since the previous mark under `label` and restart the
    /// clock for the next feature block.
    fn mark_feature(&mut self, label: &str) {
        self.feature_times
            .push((label.to_string(), self.feature_mark.elapsed().as_secs_f64()));
        self.feature_mark = std::time::Instant::now();
    }
}

fn validate_resign_spl_formats(config: &ResignConfig) -> anyhow::Result<()> {
    if let Some(spl) = config.boot_spl.as_deref() {
        validate_spl_format(spl)?;
    }
    if let Some(spl) = config.vendor_spl.as_deref() {
        validate_vendor_spl_format(spl)?;
    }
    if let Some(spl) = config.system_spl.as_deref() {
        validate_system_spl_format(spl)?;
    }
    Ok(())
}

/// Stage every top-level input file into `out_dir`. Returns the paths that a
/// move left as private inodes.
fn stage_resign_inputs<S>(
    input: &Path,
    out_dir: &Path,
    move_inputs: bool,
    events: &mut S,
) -> anyhow::Result<Vec<PathBuf>>
where
    S: EventSink + ?Sized,
{
    // Copy ALL input files to output first (preserves non-.img files like .elf,
    // .mbn). The apply pipeline hands us a disposable stage directory and asks
    // for a move instead, which leaves private inodes behind and avoids
    // copying every partition only to break the hard link afterwards.
    let mut moved_private_paths: Vec<PathBuf> = Vec::new();
    if move_inputs {
        let (stats, private) = move_all_top_level_files(input, out_dir)?;
        moved_private_paths = private;
        message(
            events,
            MessageLevel::Info,
            format!(
                "resign: moved {} inputs ({} hardlinks, {} copies)",
                stats.moved, stats.hard_links, stats.copies
            ),
        );
    } else {
        copy_all_top_level_files(input, out_dir)?;
    }
    Ok(moved_private_paths)
}

/// Resolve the effective rollback override and the list of images to re-sign.
fn resolve_resign_rollback<S>(
    input: &Path,
    config: &ResignConfig,
    all_images: Vec<PathBuf>,
    report: &mut PipelineReport,
    events: &mut S,
) -> anyhow::Result<(Option<u64>, Vec<PathBuf>)>
where
    S: EventSink + ?Sized,
{
    // Resolve --rollback. The flag's purpose is to override the AVB
    // rollback_index on boot.img / vbmeta_system.img so an older firmware can
    // be installed on a device whose anti-rollback counter has already been
    // raised; either lowering or raising the value is a legitimate operation.
    // Show the old/new pair in UTC date form and ask the user to confirm
    // before any image is touched. Answering `n` (or running on a
    // non-interactive stdin, e.g. `--progress-format jsonl`) skips the
    // rollback override; the rest of the resign stage continues normally and
    // every resignable image is re-signed without rollback rewrites.
    let mut effective_rollback: Option<u64> = None;
    let images: Vec<PathBuf>;
    if let Some(new_ri) = config.rollback_index {
        let filtered: Vec<PathBuf> = all_images
            .iter()
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| ROLLBACK_TARGETS.contains(&n))
                    .unwrap_or(false)
            })
            .cloned()
            .collect();
        if filtered.is_empty() {
            return Err(anyhow::anyhow!(
                "--rollback requested but none of {:?} were found under {}",
                ROLLBACK_TARGETS,
                input.display()
            ));
        }
        let mut current_ris: Vec<(PathBuf, u64)> = Vec::with_capacity(filtered.len());
        for path in &filtered {
            let filename = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let current_ri = read_rollback_index(path)
                .with_context(|| format!("Failed to read rollback_index from {}", filename))?;
            current_ris.push((path.clone(), current_ri));
        }
        // Use the first target's current rollback as the representative
        // "from" for the pipeline report. All targets share the same
        // requested "to" value.
        let representative_from = current_ris.first().map(|(_, ri)| *ri).unwrap_or(0);
        match confirm_rollback_change(events, &current_ris, new_ri) {
            RollbackConfirmation::Accepted => {
                effective_rollback = Some(new_ri);
                images = filtered;
                report.rollback = Some(rollback_record(representative_from, new_ri, true, ""));
            }
            RollbackConfirmation::DeclinedByUser => {
                message(
                    events,
                    MessageLevel::Warning,
                    "resign: rollback reset declined; re-signing without rollback override"
                        .to_string(),
                );
                effective_rollback = None;
                images = all_images;
                report.rollback = Some(rollback_record(
                    representative_from,
                    new_ri,
                    false,
                    "declined by user",
                ));
            }
            RollbackConfirmation::SkippedNonInteractive => {
                message(
                    events,
                    MessageLevel::Warning,
                    "resign: rollback reset needs a terminal prompt; re-signing without override"
                        .to_string(),
                );
                effective_rollback = None;
                images = all_images;
                report.rollback = Some(rollback_record(
                    representative_from,
                    new_ri,
                    false,
                    "no interactive prompt available",
                ));
            }
        }
    } else {
        images = all_images;
    }
    Ok((effective_rollback, images))
}

/// `(old, new)` value pair of an SPL the resign stage changed.
type SplChange = (String, String);

/// Apply --vendor-spl / --system-spl. Returns the `(old, new)` pair of each
/// SPL that actually changed.
fn resign_ext_spl<S>(
    run: &mut ResignRun<'_>,
    events: &mut S,
) -> anyhow::Result<(Option<SplChange>, Option<SplChange>)>
where
    S: EventSink + ?Sized,
{
    let out_dir = run.out_dir;
    let config = run.config;
    let effective_rollback = run.effective_rollback;

    let vendor_spl_applied = match config.vendor_spl.as_deref() {
        Some(new_spl) => run_ext_spl_step(
            &VENDOR_SPL_STEP,
            new_spl,
            VbmetaPrep {
                out_dir,
                config,
                effective_rollback,
                local_inode_cache: &mut run.local_inode_cache,
                images: &mut run.images,
                prepared_vbmeta: &mut run.prepared_vbmeta,
            },
            &mut run.dirty_partitions,
            &mut run.report.vendor_spl,
            events,
        )?,
        None => None,
    };

    let system_spl_applied = match config.system_spl.as_deref() {
        Some(new_spl) => run_ext_spl_step(
            &SYSTEM_SPL_STEP,
            new_spl,
            VbmetaPrep {
                out_dir,
                config,
                effective_rollback,
                local_inode_cache: &mut run.local_inode_cache,
                images: &mut run.images,
                prepared_vbmeta: &mut run.prepared_vbmeta,
            },
            &mut run.dirty_partitions,
            &mut run.report.system_spl,
            events,
        )?,
        None => None,
    };
    Ok((vendor_spl_applied, system_spl_applied))
}

/// Apply --fuck-lgsi to system.img (dm-verity deferred).
fn resign_fuck_lgsi<S>(
    run: &mut ResignRun<'_>,
    lgsi_mode: &FuckLgsiMode,
    events: &mut S,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    let out_dir = run.out_dir;
    let mut fuck_lgsi_applied: Option<(String, String)> = None;
    require_images_exist(
        "--fuck-lgsi",
        out_dir,
        &["system.img", "vbmeta_system.img", "product.img"],
    )?;
    let lgsi_mode = match lgsi_mode {
        FuckLgsiMode::Config(path) => {
            FuckLgsiMode::Config(retain_configured_input(path, out_dir, WORKSPACE_JSON_NAME)?)
        }
        FuckLgsiMode::Interactive => FuckLgsiMode::Interactive,
    };
    ensure_images_local(
        &mut run.local_inode_cache,
        out_dir,
        &["system.img", "vbmeta_system.img"],
    )?;
    let system_path = out_dir.join("system.img");
    let vbmeta_system_path = out_dir.join("vbmeta_system.img");
    let product_path = out_dir.join("product.img");
    let lgsi_input = FuckLgsiInput {
        system_image: &system_path,
        vbmeta_system_image: &vbmeta_system_path,
        product_image: &product_path,
        workspace_dir: out_dir,
        mode: lgsi_mode,
    };
    // Defer dm-verity regen: the mutation (framework.jar / ZuiSettings
    // patches) runs here, but system.img's hash tree is rebuilt once by
    // the deferred pass so it folds in any --system-spl / --debloat edits.
    let outcome = apply_fuck_lgsi_with_progress(&lgsi_input, true, None, events)?;
    match outcome {
        FuckLgsiOutcome::Patched {
            applied,
            skipped,
            old_root_digest,
            new_root_digest,
        } => {
            for change in &applied {
                let LgsiFeatureChange {
                    name,
                    from,
                    to,
                    invoke_direct_offset_in_jar,
                } = change;
                message(
                    events,
                    MessageLevel::Info,
                    format!("lgsi {name}: {from} -> {to} @{invoke_direct_offset_in_jar:#x}"),
                );
            }
            for skip in &skipped {
                let LgsiFeatureSkip { name, reason } = skip;
                message(
                    events,
                    MessageLevel::Warning,
                    format!("lgsi {name}: skipped ({reason})"),
                );
            }
            message(
                events,
                MessageLevel::Info,
                format!("lgsi: {} features toggled in system.img", applied.len(),),
            );
            let report_applied: Vec<ReportLgsiChange> = applied
                .iter()
                .map(|c| ReportLgsiChange {
                    name: c.name.clone(),
                    from: c.from,
                    to: c.to,
                })
                .collect();
            let report_skipped: Vec<ReportLgsiSkip> = skipped
                .iter()
                .map(|s| ReportLgsiSkip {
                    name: s.name.clone(),
                    reason: s.reason.to_string(),
                })
                .collect();
            run.report.lgsi = Some(ReportLgsiRecord {
                applied: report_applied,
                skipped: report_skipped,
                // `new_root_digest` is empty here (verity deferred); the
                // deferred pass back-fills it after the single regen.
                old_root_digest: old_root_digest.clone(),
                new_root_digest: new_root_digest.clone(),
            });
            fuck_lgsi_applied = Some((old_root_digest, new_root_digest));
            run.dirty_partitions
                .insert("system".to_string(), system_path.clone());
        }
        FuckLgsiOutcome::NotApplicable { reason } => {
            message(
                events,
                MessageLevel::Warning,
                format!("lgsi: skipped ({reason}); system.img and vbmeta_system.img untouched"),
            );
        }
    }
    // The patch above invalidates vbmeta_system.img's existing
    // signature. Make sure it ends up in the resign list even when an
    // unrelated filter (e.g. --rollback) would otherwise have skipped
    // it.
    if fuck_lgsi_applied.is_some() {
        ensure_image_in_resign_list(&mut run.images, out_dir, "vbmeta_system.img");
    }
    Ok(())
}

/// Apply every --plus `.dbp` document (dm-verity deferred) and record the
/// outcome in the report.
fn resign_plus<S>(run: &mut ResignRun<'_>, events: &mut S) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    let out_dir = run.out_dir;
    let config = run.config;
    let effective_rollback = run.effective_rollback;

    // Parse every .dbp up front so a malformed patch fails fast before
    // any image is touched.
    let mut docs: Vec<(String, crate::dbp::DbpDocument)> = Vec::with_capacity(config.plus.len());
    for path in &config.plus {
        let doc = crate::dbp::load_dbp(path)?;
        let source = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("(unnamed)")
            .to_string();
        docs.push((source, doc));
    }

    // Apply every document's ops per partition in one pass. Grouping by
    // target file keeps each APK read/unzip/recompress to a single pass
    // even when several `.dbp` files touch the same file; per-document
    // op counts are reconstructed from the landed flags.
    let mut results_by_partition: BTreeMap<String, Vec<Vec<crate::dbp::DbpFileResult>>> =
        BTreeMap::new();
    let mut boot_partitions: BTreeMap<String, bool> = BTreeMap::new();
    let doc_refs: Vec<&crate::dbp::DbpDocument> = docs.iter().map(|(_, doc)| doc).collect();
    for partition in crate::dbp::referenced_partitions(doc_refs.iter().copied()) {
        let img_name = format!("{partition}.img");
        if !out_dir.join(&img_name).exists() {
            continue;
        }
        ensure_images_local(&mut run.local_inode_cache, out_dir, &[&img_name])?;
        let img_path = out_dir.join(&img_name);
        // A boot image ramdisk edit rewrites the image's own AVB hash
        // descriptor, so verify and re-sign its still-valid VBMeta first;
        // the resign loop re-authenticates it after.
        let boot_image = crate::bootimg::is_boot_image(&img_path)?;
        if boot_image {
            prepare_vbmeta_mutation(
                &img_name,
                out_dir,
                config,
                effective_rollback,
                &mut run.local_inode_cache,
                &mut run.images,
                &mut run.prepared_vbmeta,
            )?;
        }
        let per_doc =
            crate::dbp::apply_partition_ops(&img_path, &partition, doc_refs.iter().copied())?;
        let modified = per_doc.iter().flatten().any(|r| r.ops_applied > 0);
        // Hash-footer images (a boot image ramdisk edit) already carry
        // their new digest; only hashtree images need the deferred pass.
        if modified && crate::avb_descriptor::read_hashtree_params(&img_path, &partition)?.is_some()
        {
            run.dirty_partitions.insert(partition.clone(), img_path);
        }
        results_by_partition.insert(partition.clone(), per_doc);
        boot_partitions.insert(partition, boot_image);
    }

    let mut plus_patches: Vec<ReportPlusPatchRecord> = Vec::new();
    for (doc_idx, (source, doc)) in docs.iter().enumerate() {
        let mut file_records: Vec<ReportPlusFileRecord> = Vec::new();
        let mut target_files_found = 0usize;
        for partition in crate::dbp::referenced_partitions([doc]) {
            let img_name = format!("{partition}.img");
            let Some(per_doc) = results_by_partition.get(&partition) else {
                message(
                    events,
                    MessageLevel::Warning,
                    format!("patch {source}: {img_name} not found; skipped its ops"),
                );
                continue;
            };
            let results = &per_doc[doc_idx];
            if results.is_empty() {
                continue;
            }
            let boot_image = boot_partitions.get(&partition).copied().unwrap_or(false);
            for r in results {
                if !r.target_found {
                    message(
                        events,
                        MessageLevel::Warning,
                        format!(
                            "patch {source}: {partition}:{} not found; skipped {} ops",
                            r.file, r.ops_skipped
                        ),
                    );
                    continue;
                }
                target_files_found += 1;
                if r.ops_applied == 0 {
                    message(
                        events,
                        MessageLevel::Warning,
                        format!(
                            "patch {source} -> {partition}:{}: 0 applied, {} skipped (no exact site)",
                            r.file, r.ops_skipped
                        ),
                    );
                } else {
                    let avb = if boot_image {
                        "hash descriptor updated"
                    } else {
                        "verity deferred"
                    };
                    message(
                        events,
                        MessageLevel::Info,
                        format!(
                            "patch {source} -> {partition}:{}: {} applied, {} skipped ({avb})",
                            r.file, r.ops_applied, r.ops_skipped
                        ),
                    );
                }
                file_records.push(ReportPlusFileRecord {
                    partition: partition.clone(),
                    file: r.file.clone(),
                    ops_applied: r.ops_applied,
                    ops_skipped: r.ops_skipped,
                    patched_entries: r.patched_entries.clone(),
                });
            }
        }
        if file_records.iter().all(|file| file.ops_applied == 0) {
            let reason = if target_files_found == 0 {
                "matched no target files"
            } else {
                "found its target files, but applied no operations (no exact site or refused by safety validation)"
            };
            message(
                events,
                MessageLevel::Warning,
                format!("patch {source}: {} {reason}; images untouched", doc.name,),
            );
        }
        plus_patches.push(ReportPlusPatchRecord {
            name: doc.name.clone(),
            source: source.clone(),
            files: file_records,
        });
    }
    if !plus_patches.is_empty() {
        run.report.plus = Some(ReportPlusRecord {
            patches: plus_patches,
            // Back-filled by the deferred verity pass below.
            verity: Vec::new(),
        });
    }
    Ok(())
}

fn resign_deferred_verity<S>(run: &mut ResignRun<'_>, events: &mut S) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    let out_dir = run.out_dir;
    let config = run.config;
    let effective_rollback = run.effective_rollback;

    // Deferred dm-verity: regenerate each mutated partition's hash tree exactly
    // once (coalescing --system-spl / --fuck-lgsi / --debloat that touched the
    // same partition), propagate the new root digest to the footer + owning
    // vbmeta, and back-fill the report entries that record a verity change.
    // Signed owning VBMeta images are verified/re-signed before their first
    // descriptor write, then authenticated after all writes in the main loop.
    for (partition, image_path) in &run.dirty_partitions {
        let partition_verity_started = std::time::Instant::now();
        let Some(finalized) = finalize_partition_verity(events, out_dir, partition, image_path)?
        else {
            continue;
        };
        run.feature_times.push((
            format!("verity:{partition}"),
            partition_verity_started.elapsed().as_secs_f64(),
        ));
        let FinalizedPartitionVerity {
            old_hex,
            new_hex,
            pending_vbmeta_patch,
        } = finalized;
        if let Some(patch) = pending_vbmeta_patch {
            prepare_vbmeta_mutation(
                &patch.image_name,
                out_dir,
                config,
                effective_rollback,
                &mut run.local_inode_cache,
                &mut run.images,
                &mut run.prepared_vbmeta,
            )?;
            crate::avb_descriptor::patch_hashtree_root_digest(
                &out_dir.join(&patch.image_name),
                &patch.partition_name,
                &patch.root_digest,
            )?;
        }
        if partition == "system" {
            if let Some(lgsi) = run.report.lgsi.as_mut() {
                lgsi.old_root_digest = old_hex.clone();
                lgsi.new_root_digest = new_hex.clone();
            }
        }
        if let Some(plus) = run.report.plus.as_mut() {
            let touched = plus.patches.iter().any(|p| {
                p.files
                    .iter()
                    .any(|f| f.partition == *partition && f.ops_applied > 0)
            });
            if touched {
                plus.verity
                    .push((partition.clone(), old_hex.clone(), new_hex.clone()));
            }
        }
        if let Some(debloat) = run.report.debloat.as_mut() {
            for p in debloat.partitions.iter_mut() {
                if p.partition == *partition {
                    p.old_root_digest = old_hex.clone();
                    p.new_root_digest = new_hex.clone();
                }
            }
        }
        if let Some(overlay) = run.report.overlay.as_mut()
            && overlay.partition == *partition
        {
            overlay.old_root_digest = old_hex.clone();
            overlay.new_root_digest = new_hex.clone();
        }
        if let Some(spoof) = run.report.spoof.as_mut()
            && spoof.partition == *partition
        {
            spoof.old_root_digest = old_hex.clone();
            spoof.new_root_digest = new_hex.clone();
        }
    }
    Ok(())
}

/// Check that --boot-spl has a boot.img to patch and make it private before
/// the resign loop writes it.
fn prepare_resign_boot_spl(
    run: &mut ResignRun<'_>,
    input: &Path,
    new_spl: &str,
) -> anyhow::Result<()> {
    validate_spl_format(new_spl)?;
    let boot_image_in_images = run.images.iter().any(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .map(|n| n == "boot.img")
            .unwrap_or(false)
    });
    if !boot_image_in_images {
        return Err(anyhow::anyhow!(
            "--boot-spl requested but boot.img was not found under {}",
            input.display()
        ));
    }
    ensure_images_local(&mut run.local_inode_cache, run.out_dir, &["boot.img"])?;
    Ok(())
}

/// The resign loop. Returns `(resigned_count, skipped_unsigned_count)`.
fn resign_images<S>(
    run: &mut ResignRun<'_>,
    vendor_spl_applied: &Option<(String, String)>,
    system_spl_applied: &Option<(String, String)>,
    events: &mut S,
) -> anyhow::Result<(usize, usize)>
where
    S: EventSink + ?Sized,
{
    let out_dir = run.out_dir;
    let config = run.config;
    let effective_rollback = run.effective_rollback;
    let mut boot_spl_applied: Option<(String, String)> = None;

    let mut resigned_count = 0usize;
    let mut skipped_unsigned_count = 0usize;
    let mut unsigned_skip_hint_emitted = false;
    let resign_algorithm = config.algorithm.clone().or_else(|| {
        avbtool_rs::crypto::load_key_from_spec(&config.key)
            .ok()
            .and_then(|key| key.algorithm().ok())
    });

    // Break the input hard links for every image up front, in parallel.
    // `copy_all_top_level_files` hard-links same-volume inputs, and each image
    // must be private before resign mutates it. On Windows `is_hardlinked`
    // cannot be answered cheaply, so this copies every image once; doing it
    // one image at a time would serialise the copy ahead of the signing loop.
    let inode_started = std::time::Instant::now();
    materialize_local_inodes_parallel(&run.images, out_dir, &mut run.local_inode_cache)?;
    message(
        events,
        MessageLevel::Info,
        format!(
            "resign: staged private images in {:.1}s",
            inode_started.elapsed().as_secs_f64()
        ),
    );

    for (index, path) in run.images.iter().enumerate() {
        let filename = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_string();

        let out_path = out_dir.join(&filename);
        // Every resign write must hit a private inode. The boot SPL update now
        // runs after the dependency verifies and re-signs the original image.
        run.local_inode_cache.ensure(&out_path)?;

        let mut boot_spl_outcome = None;
        let result: anyhow::Result<_> =
            if let Some(prepared) = run.prepared_vbmeta.remove(&filename) {
                prepared.finish()
            } else if filename == "boot.img"
                && let Some(new_spl) = config.boot_spl.as_deref()
            {
                resign_image_with_security_patch(
                    &out_path,
                    &config.key,
                    config.algorithm.as_deref(),
                    config.force,
                    effective_rollback,
                    new_spl,
                )
                .map(|outcome| {
                    boot_spl_outcome = Some(outcome.spl);
                    outcome.resign
                })
            } else {
                avbtool_rs::resign::resign_image_with_options(
                    &out_path,
                    &config.key,
                    config.algorithm.as_deref(),
                    config.force,
                    effective_rollback,
                    false,
                )
                .map_err(anyhow::Error::from)
            };

        match result.with_context(|| format!("Failed to resign {}", filename))? {
            avbtool_rs::resign::ResignOutcome::Resigned => {
                resigned_count += 1;
                run.report.resigned_images.push(filename.clone());
                let algorithm = resign_algorithm
                    .as_deref()
                    .map(|name| format!(" ({name})"))
                    .unwrap_or_default();
                message(
                    events,
                    MessageLevel::Info,
                    format!(
                        "resign [{}/{}] {}: signed{}",
                        index + 1,
                        run.images.len(),
                        filename,
                        algorithm
                    ),
                );
            }
            avbtool_rs::resign::ResignOutcome::SkippedUnsigned => {
                skipped_unsigned_count += 1;
                let hint = if unsigned_skip_hint_emitted {
                    ""
                } else {
                    unsigned_skip_hint_emitted = true;
                    "; --force signs unsigned AVB images"
                };
                message(
                    events,
                    MessageLevel::Info,
                    format!(
                        "resign [{}/{}] {}: skipped (AVB NONE{})",
                        index + 1,
                        run.images.len(),
                        filename,
                        hint
                    ),
                );
            }
        }

        if let Some(outcome) = boot_spl_outcome {
            record_boot_spl_outcome(outcome, &mut run.report, &mut boot_spl_applied, events)?;
        }

        verify_resigned_image(
            &filename,
            &out_path,
            effective_rollback,
            &boot_spl_applied,
            vendor_spl_applied,
            system_spl_applied,
        )?;
    }
    Ok((resigned_count, skipped_unsigned_count))
}

fn record_boot_spl_outcome<S>(
    outcome: BootSplPatchOutcome,
    report: &mut PipelineReport,
    boot_spl_applied: &mut Option<(String, String)>,
    events: &mut S,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    match outcome {
        BootSplPatchOutcome::Patched { old, new } => {
            message(
                events,
                MessageLevel::Info,
                format!("resign boot.img: {} {} -> {}", BOOT_SPL_PROPERTY, old, new),
            );
            report.boot_spl = Some(ReportSplRecord {
                property: BOOT_SPL_PROPERTY.to_string(),
                from: Some(old.clone()),
                to: new.clone(),
                applied: true,
                reason: String::new(),
            });
            *boot_spl_applied = Some((old, new));
        }
        BootSplPatchOutcome::SkippedNotNewer { old, requested } => {
            message(
                events,
                MessageLevel::Warning,
                format!(
                    "resign boot.img: {} unchanged (requested {}, current {}); image re-signed",
                    BOOT_SPL_PROPERTY, requested, old
                ),
            );
            report.boot_spl = Some(ReportSplRecord {
                property: BOOT_SPL_PROPERTY.to_string(),
                from: Some(old.clone()),
                to: requested.clone(),
                applied: false,
                reason: format!("requested {requested} is not newer than current {old}"),
            });
        }
        BootSplPatchOutcome::NotFound => {
            return Err(anyhow::anyhow!(
                "boot.img has no {} property descriptor; cannot apply --boot-spl",
                BOOT_SPL_PROPERTY
            ));
        }
    }
    Ok(())
}

/// Post-resign verification of one image: rollback index and every SPL the
/// stage changed.
fn verify_resigned_image(
    filename: &str,
    out_path: &Path,
    effective_rollback: Option<u64>,
    boot_spl_applied: &Option<(String, String)>,
    vendor_spl_applied: &Option<(String, String)>,
    system_spl_applied: &Option<(String, String)>,
) -> anyhow::Result<()> {
    if let Some(expected_ri) = effective_rollback {
        let actual_ri = read_rollback_index(out_path)
            .with_context(|| format!("Failed to re-read rollback_index from {}", filename))?;
        if actual_ri != expected_ri {
            return Err(anyhow::anyhow!(
                "Post-resign verification failed for {}: rollback_index is {} but expected {}",
                filename,
                actual_ri,
                expected_ri
            ));
        }
    }

    if let Some((_, expected_spl)) = boot_spl_applied {
        if filename == "boot.img" {
            let actual = crate::boot_spl::read_security_patch(out_path)
                .with_context(|| format!("Failed to re-read boot SPL from {}", filename))?;
            match actual.as_deref() {
                Some(value) if value == expected_spl => {}
                other => {
                    return Err(anyhow::anyhow!(
                        "Post-resign verification failed for {}: {} is {:?} but expected {:?}",
                        filename,
                        BOOT_SPL_PROPERTY,
                        other,
                        expected_spl
                    ));
                }
            }
        }
    }

    if let Some((_, expected_spl)) = vendor_spl_applied {
        verify_ext_spl_after_resign(&VENDOR_SPL_STEP, filename, out_path, expected_spl)?;
    }

    if let Some((_, expected_spl)) = system_spl_applied {
        verify_ext_spl_after_resign(&SYSTEM_SPL_STEP, filename, out_path, expected_spl)?;
    }
    Ok(())
}

/// Close out the resign stage: check every prepared VBMeta was finalized,
/// summarize, warn on a key change, write the report and the timing
/// breakdown.
fn finish_resign_report<S>(
    run: &mut ResignRun<'_>,
    resigned_count: usize,
    skipped_unsigned_count: usize,
    original_key_pubkey_sha1: Option<String>,
    new_key_pubkey_sha1: Option<String>,
    events: &mut S,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    let out_dir = run.out_dir;
    let report = &mut run.report;

    if !run.prepared_vbmeta.is_empty() {
        return Err(anyhow::anyhow!(
            "prepared VBMeta image(s) were not finalized by the resign loop: {}",
            run.prepared_vbmeta
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    if let Some(ri) = run.effective_rollback {
        message(
            events,
            MessageLevel::Info,
            format!(
                "resign: rollback index reset to {} ({} images re-signed: {})",
                format_unix_timestamp_utc(ri),
                resigned_count,
                run.images
                    .iter()
                    .filter_map(|p| p.file_name().and_then(|n| n.to_str()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    } else {
        message(
            events,
            MessageLevel::Info,
            format!(
                "resign: {} signed, {} skipped (unsigned AVB)",
                resigned_count, skipped_unsigned_count
            ),
        );
    }

    if let (Some(orig), Some(new)) = (
        original_key_pubkey_sha1.as_deref(),
        new_key_pubkey_sha1.as_deref(),
    ) && orig != new
    {
        message(
            events,
            MessageLevel::Warning,
            format!(
                "resign: signing key changed {} -> {}; flash an abl.elf that accepts the new key or the device may not boot",
                orig, new
            ),
        );
        report.signing_key_change = Some(ReportSigningKeyChange {
            old_pubkey_sha1: orig.to_string(),
            new_pubkey_sha1: new.to_string(),
        });
    }

    // Write the pipeline report before the stage emits StageCompleted.
    // Skip silently when the stage made no observable mutations (e.g. a
    // pure re-sign with no flags ran the resign loop but didn't bump
    // SPL / rollback / LGSI; the resigned_images list still triggers a
    // report so users can see what got touched).
    report.finish();
    if report.has_content() {
        let report_path = out_dir.join("report.html");
        if let Err(e) = report.write(&report_path) {
            message(
                events,
                MessageLevel::Warning,
                format!(
                    "report: could not write {}: {e}; resign continues",
                    report_path.display()
                ),
            );
        } else {
            message(
                events,
                MessageLevel::Info,
                format!("report: {}", report_path.display()),
            );
        }
    }

    let feature_summary = run
        .feature_times
        .iter()
        .map(|(name, seconds)| format!("{name} {seconds:.1}s"))
        .collect::<Vec<_>>()
        .join(", ");
    if !feature_summary.is_empty() {
        message(
            events,
            MessageLevel::Info,
            format!("resign: breakdown: {feature_summary}"),
        );
    }
    Ok(())
}

fn read_rollback_index(path: &Path) -> anyhow::Result<u64> {
    let entries = avbtool_rs::info::scan_input(path)?;
    let entry = entries
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("No AVB scan entry for {}", path.display()))?;
    match entry.result {
        avbtool_rs::info::ScanResult::Avb(info) => Ok(info.header.rollback_index),
        avbtool_rs::info::ScanResult::None => {
            Err(anyhow::anyhow!("{} is not an AVB image", path.display()))
        }
        avbtool_rs::info::ScanResult::Error(msg) => Err(anyhow::anyhow!(
            "Failed to parse AVB metadata in {}: {}",
            path.display(),
            msg
        )),
    }
}

/// Read the embedded public-key SHA-1 from an AVB image's vbmeta blob.
/// Returns `Ok(None)` for unsigned (algorithm = NONE) or non-AVB images,
/// since `abl.elf`-side key acceptance only matters for partitions that
/// actually carry a signature.
fn read_image_pubkey_sha1(path: &Path) -> anyhow::Result<Option<String>> {
    let entries = avbtool_rs::info::scan_input(path)?;
    let Some(entry) = entries.into_iter().next() else {
        return Ok(None);
    };
    match entry.result {
        avbtool_rs::info::ScanResult::Avb(info) => Ok(info.public_key_sha1),
        avbtool_rs::info::ScanResult::None => Ok(None),
        avbtool_rs::info::ScanResult::Error(_) => Ok(None),
    }
}

/// Format a Unix timestamp as e.g. `Thu Feb 26 02:40:50 UTC 2026`.
/// Thin re-export over the shared `time_format::format_unix_timestamp_utc`
/// so this module keeps a stable in-file symbol for the rollback
/// prompt site.
fn format_unix_timestamp_utc(ts: u64) -> String {
    crate::time_format::format_unix_timestamp_utc(ts)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RollbackConfirmation {
    Accepted,
    DeclinedByUser,
    SkippedNonInteractive,
}

/// Show the current and requested AVB `rollback_index` for each target image
/// in UTC date form and ask the operator to confirm through the front-end's
/// [`EventSink::prompt`]. Front-ends that cannot ask (`--progress-format
/// jsonl`, piped stdin, CI) answer `Unavailable`, which maps to
/// `SkippedNonInteractive` so the rest of the pipeline keeps running.
fn confirm_rollback_change<S>(
    events: &mut S,
    current_ris: &[(PathBuf, u64)],
    new_ri: u64,
) -> RollbackConfirmation
where
    S: EventSink + ?Sized,
{
    let mut details = vec!["About to rewrite AVB rollback_index:".to_string()];
    for (path, current_ri) in current_ris {
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        details.push(format!(
            "  {filename}: {current_ri} ({}) -> {new_ri} ({})",
            format_unix_timestamp_utc(*current_ri),
            format_unix_timestamp_utc(new_ri),
        ));
    }
    let prompt = Prompt::Confirm {
        details,
        question: "Proceed with rollback rewrite?".to_string(),
    };
    match events.prompt(&prompt) {
        PromptReply::Accepted => RollbackConfirmation::Accepted,
        PromptReply::Declined => RollbackConfirmation::DeclinedByUser,
        PromptReply::Unavailable => RollbackConfirmation::SkippedNonInteractive,
    }
}

fn run_repack_stage<S>(input: &Path, out_dir: &Path, events: &mut S) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    events.emit(ProgressEvent::StageStarted {
        stage: StageKind::Repack,
    });

    recreate_dir_safe(out_dir, &[input])?;
    let catalog = dynobox_xml::XmlCatalog::from_dir(input)?;
    // Validate the super group exists up-front with the historical message;
    // the layout itself is parsed below after the rawprogram XMLs are staged.
    if catalog.group_for("super").is_none() {
        return Err(anyhow::anyhow!(
            "Super partition group not found in XML catalog."
        ));
    }

    let mut xml_paths = Vec::new();
    if let Ok(entries) = std::fs::read_dir(input) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let name = path.file_name().unwrap().to_string_lossy();
                if name.starts_with("rawprogram") && name.ends_with(".xml") {
                    let out_xml = out_dir.join(name.as_ref());
                    // Apply may already have written a rewritten copy (for a
                    // split partition whose vendor chunk layout no longer fits
                    // the payload image). Keep it; only materialize the XML when
                    // the output has none yet.
                    if !out_xml.exists() {
                        std::fs::copy(&path, &out_xml)?;
                    }
                    xml_paths.push(out_xml);
                }
            }
        }
    }

    let source_layout = load_super_layout_for_repack(&catalog, input)?
        .ok_or_else(|| anyhow::anyhow!("Super partition group not found in XML catalog."))?;
    dynobox_super::repack_super_image(&source_layout, input, out_dir, &xml_paths)?;

    events.emit(ProgressEvent::StageCompleted {
        stage: StageKind::Repack,
    });
    Ok(())
}

fn run_repack_pipeline<S>(
    base_input_dir: &Path,
    image_dir: &Path,
    final_output_dir: &Path,
    scratch_dir: &Path,
    events: &mut S,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    let repack_stage_dir = scratch_dir.join("repack_stage");
    recreate_dir(&repack_stage_dir)?;

    let prepare_started = std::time::Instant::now();
    events.emit(ProgressEvent::StageStarted {
        stage: StageKind::PrepareRepack,
    });
    let prep_stats = prepare_repack_stage(base_input_dir, image_dir, &repack_stage_dir)?;
    message(
        events,
        MessageLevel::Info,
        format!(
            "prepare_repack: {} rawprogram XMLs, {} super chunks, {} images ({} hardlinks, {} copies)",
            prep_stats.xml_count,
            prep_stats.super_count,
            prep_stats.image_count,
            prep_stats.transfers.hard_links,
            prep_stats.transfers.copies
        ),
    );
    events.emit(ProgressEvent::StageCompleted {
        stage: StageKind::PrepareRepack,
    });

    let prepare_elapsed = prepare_started.elapsed().as_secs_f64();

    let pack_started = std::time::Instant::now();
    run_repack_stage(&repack_stage_dir, final_output_dir, events)?;
    let pack_elapsed = pack_started.elapsed().as_secs_f64();

    let copy_started = std::time::Instant::now();
    let final_copy_stats = copy_all_top_level_files(image_dir, final_output_dir)?;
    let copy_elapsed = copy_started.elapsed().as_secs_f64();
    message(
        events,
        MessageLevel::Info,
        format!(
            "repack: {} hardlinks, {} copies",
            final_copy_stats.hard_links, final_copy_stats.copies
        ),
    );

    // Remove standalone dynamic partition images from output — they are now
    // packed inside the super_*.img chunks produced by repack.
    message(
        events,
        MessageLevel::Info,
        format!(
            "repack: prepare {prepare_elapsed:.1}s, pack {pack_elapsed:.1}s, copy {copy_elapsed:.1}s"
        ),
    );

    let catalog = dynobox_xml::XmlCatalog::from_dir(&repack_stage_dir)?;
    if let Ok(Some(layout)) = load_super_layout_for_repack(&catalog, &repack_stage_dir) {
        let mut removed = 0usize;
        for name in layout.dynamic_partition_names() {
            let img_path = final_output_dir.join(format!("{name}.img"));
            if img_path.exists() {
                std::fs::remove_file(&img_path)?;
                removed += 1;
            }
        }
        if removed > 0 {
            message(
                events,
                MessageLevel::Info,
                format!(
                    "repack: {} standalone dynamic images packed into super",
                    removed
                ),
            );
        }
    }

    Ok(())
}

fn collect_resignable_images(input: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut images = Vec::new();
    let split_fragments = collect_split_fragment_filenames(input);
    // Surface the underlying I/O error instead of silently returning
    // an empty list. A typo'd `--input` path or permission denied
    // used to produce a green-light "Re-signed 0 images" run; the
    // stage would then proceed to write an empty output directory.
    // Per-entry errors are also propagated (not flattened) so a
    // mid-directory failure cannot silently drop images.
    let entries = std::fs::read_dir(input).with_context(|| {
        format!(
            "failed to enumerate resign input directory `{}`",
            input.display()
        )
    })?;
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "failed to read directory entry under resign input `{}`",
                input.display()
            )
        })?;
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("img") {
            continue;
        }

        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if file_name.starts_with("super_") {
            continue;
        }
        if split_fragments.contains(file_name) {
            continue;
        }

        if let Ok(img_type) = avbtool_rs::parser::detect_avb_image_type(&path)
            && img_type != avbtool_rs::parser::AvbImageType::None
            && image_has_parseable_descriptors(&path)
        {
            images.push(path);
        }
    }
    Ok(images)
}

/// Probe `path` with the AVB info scanner. Some images carry a footer magic
/// but malformed descriptors (notably recovery.img produced by certain Lenovo
/// OTA payloads); the resign code cannot walk those and would abort the whole
/// stage. Skip them at collection time so the stage can still process the
/// rest of the image set.
fn image_has_parseable_descriptors(path: &Path) -> bool {
    match avbtool_rs::info::scan_input(path) {
        Ok(entries) => entries
            .into_iter()
            .next()
            .is_some_and(|entry| matches!(entry.result, avbtool_rs::info::ScanResult::Avb(_))),
        Err(_) => false,
    }
}

use crate::verify::collect_split_fragment_filenames;

/// Lowercased filenames referenced by the `<program label="super">` records.
/// Used to recognise split-super chunks that are not named `super_*.img`.
fn super_chunk_filenames(dir: &Path) -> std::collections::HashSet<String> {
    let mut names = std::collections::HashSet::new();
    if let Ok(catalog) = dynobox_xml::XmlCatalog::from_dir(dir)
        && let Some(group) = catalog.group_for("super")
    {
        for record in group.records() {
            let filename = record.filename.trim();
            if !filename.is_empty() {
                names.insert(filename.to_ascii_lowercase());
            }
        }
    }
    names
}

fn prepare_repack_stage(
    base_input_dir: &Path,
    image_dir: &Path,
    stage_dir: &Path,
) -> anyhow::Result<PrepareRepackStats> {
    let mut copied_xml = 0usize;
    let mut copied_super = 0usize;
    let mut transfers = TransferStats::default();

    // Pass 1: rawprogram XMLs. Apply rewrites a rawprogram XML when a split
    // partition's vendor chunk layout no longer fits the payload image. Prefer
    // that staged copy so repack's super rewrite layers on top of it instead
    // of reverting to the vendor XML.
    for entry in std::fs::read_dir(base_input_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if !(name.starts_with("rawprogram") && name.ends_with(".xml")) {
            continue;
        }
        let staged = image_dir.join(name);
        let source = if staged.is_file() { &staged } else { &path };
        transfers.record(materialize_file_with_fallback(
            source,
            &stage_dir.join(name),
        )?);
        copied_xml += 1;
    }

    if copied_xml == 0 {
        anyhow::bail!(
            "No rawprogram XML files found in {}.",
            base_input_dir.display()
        );
    }

    // Pass 2: the one super chunk the repack parser reads its metadata from.
    // The data chunks are rebuilt from the partition images in `image_dir`, so
    // staging every source chunk only copied the whole super (tens of GiB on
    // real firmware) for nothing.
    let metadata_chunk = dynobox_xml::XmlCatalog::from_dir(stage_dir)
        .ok()
        .and_then(|catalog| {
            catalog
                .group_for("super")
                .map(|group| group.records().into_iter().cloned().collect::<Vec<_>>())
        })
        .map(|records| {
            dynobox_super::repack_metadata_chunk_filename(&records, &[image_dir, base_input_dir])
        })
        .transpose()?
        .flatten();
    if let Some(name) = metadata_chunk {
        let staged = image_dir.join(&name);
        let source = if staged.is_file() {
            staged
        } else {
            base_input_dir.join(&name)
        };
        transfers.record(materialize_file_with_fallback(
            &source,
            &stage_dir.join(&name),
        )?);
        copied_super += 1;
    }

    if copied_super == 0 {
        anyhow::bail!(
            "No super chunk images found in {}.",
            base_input_dir.display()
        );
    }

    let image_transfers = copy_top_level_img_files(image_dir, stage_dir)?;
    let image_count = image_transfers.hard_links + image_transfers.copies;
    transfers.merge(image_transfers);
    Ok(PrepareRepackStats {
        xml_count: copied_xml,
        super_count: copied_super,
        image_count,
        transfers,
    })
}

fn prepare_image_workspace_from_unpack(
    base_input_dir: &Path,
    unpacked_image_dir: &Path,
    stage_dir: &Path,
) -> anyhow::Result<TransferStats> {
    recreate_dir(stage_dir)?;
    let mut transfers = copy_avb_top_level_img_files(base_input_dir, stage_dir)?;
    transfers.merge(copy_top_level_img_files(unpacked_image_dir, stage_dir)?);
    Ok(transfers)
}

/// Materialize selected top-level files from `src_dir` into `dst_dir`
/// (hard-link with copy fallback via [`materialize_file_with_fallback`]).
/// `keep` decides per file whether to include it, receiving the entry path
/// and its file-name string. When `skip_existing` is set, files already
/// present in `dst_dir` are left untouched. Subdirectories are always
/// skipped. Shared by the workspace-prep copy passes below.
fn materialize_top_level_files<F>(
    src_dir: &Path,
    dst_dir: &Path,
    skip_existing: bool,
    mut keep: F,
) -> anyhow::Result<TransferStats>
where
    F: FnMut(&Path, &str) -> anyhow::Result<bool>,
{
    workspace_prepare_output_dir(dst_dir)?;
    let mut transfers = TransferStats::default();
    for entry in std::fs::read_dir(src_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let file_name = path.file_name().unwrap();
        let file_name_str = file_name.to_string_lossy();
        if !keep(&path, &file_name_str)? {
            continue;
        }
        let dst = dst_dir.join(file_name);
        if skip_existing && dst.exists() {
            continue;
        }
        transfers.record(materialize_file_with_fallback(&path, &dst)?);
    }
    Ok(transfers)
}

fn copy_top_level_img_files(src_dir: &Path, dst_dir: &Path) -> anyhow::Result<TransferStats> {
    materialize_top_level_files(src_dir, dst_dir, false, |path, name| {
        Ok(path.extension().and_then(|e| e.to_str()) == Some("img") && !name.starts_with("super_"))
    })
}

/// Copy ALL top-level files from src_dir to dst_dir, skipping super_*.img chunks
/// and encrypted .x sources (those are consumed by auto-decrypt).
fn copy_all_top_level_files(src_dir: &Path, dst_dir: &Path) -> anyhow::Result<TransferStats> {
    materialize_top_level_files(src_dir, dst_dir, true, |_path, name| {
        let is_super_chunk = name.starts_with("super_") && name.ends_with(".img");
        let is_encrypted_xml = name.to_ascii_lowercase().ends_with(".x");
        Ok(!is_super_chunk && !is_encrypted_xml)
    })
}

/// Move every top-level input file into `dst_dir`, falling back to the
/// hardlink/copy materializer when the two directories are on different
/// volumes.
///
/// Used when the source directory is a pipeline staging area that is
/// discarded afterwards: renaming leaves the destination with a private inode,
/// so the resign stage skips its hard-link break copies entirely. Returns the
/// paths that ended up private, for the `LocalInodeCache`.
fn move_all_top_level_files(
    src_dir: &Path,
    dst_dir: &Path,
) -> anyhow::Result<(TransferStats, Vec<PathBuf>)> {
    workspace_prepare_output_dir(dst_dir)?;
    let mut transfers = TransferStats::default();
    let mut private = Vec::new();
    for entry in std::fs::read_dir(src_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let file_name = path.file_name().unwrap();
        let file_name_str = file_name.to_string_lossy();
        let is_super_chunk = file_name_str.starts_with("super_") && file_name_str.ends_with(".img");
        let is_encrypted_xml = file_name_str.to_ascii_lowercase().ends_with(".x");
        if is_super_chunk || is_encrypted_xml {
            continue;
        }
        let dst = dst_dir.join(file_name);
        if dst.exists() {
            continue;
        }
        match std::fs::rename(&path, &dst) {
            Ok(()) => {
                transfers.moved += 1;
                private.push(dst);
            }
            Err(_) => {
                transfers.record(materialize_file_with_fallback(&path, &dst)?);
            }
        }
    }
    Ok((transfers, private))
}

fn copy_avb_top_level_img_files(src_dir: &Path, dst_dir: &Path) -> anyhow::Result<TransferStats> {
    materialize_top_level_files(src_dir, dst_dir, false, |path, name| {
        if path.extension().and_then(|e| e.to_str()) != Some("img") || name.starts_with("super_") {
            return Ok(false);
        }
        Ok(matches!(
            avbtool_rs::parser::detect_avb_image_type(path),
            Ok(img_type) if img_type != avbtool_rs::parser::AvbImageType::None
        ))
    })
}

fn workspace_prepare_output_dir(dir: &Path) -> anyhow::Result<()> {
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
    }
    Ok(())
}

/// Replace `path` with a freshly-allocated inode that holds the same content,
/// breaking any hard-link relationship with the source it was materialized
/// from. Required before any in-place modification (resign / boot SPL patch),
/// because [`materialize_file_with_fallback`] hard-links by default and a
/// naive write through an O_RDWR handle would corrupt the original input.
/// Give every image under `out_dir` a private inode before resign mutates it.
///
/// The copies are independent, so run them concurrently; `cache` is updated
/// afterwards so the per-image loop's `ensure` becomes a no-op.
fn materialize_local_inodes_parallel(
    images: &[PathBuf],
    out_dir: &Path,
    cache: &mut LocalInodeCache,
) -> anyhow::Result<()> {
    let mut jobs: Vec<PathBuf> = Vec::new();
    for image in images {
        let Some(name) = image.file_name() else {
            continue;
        };
        let out_path = out_dir.join(name);
        if cache.seen.contains(&out_path) {
            continue;
        }
        if !is_hardlinked(&out_path).unwrap_or(true) {
            cache.seen.insert(out_path);
            continue;
        }
        jobs.push(out_path);
    }
    if jobs.is_empty() {
        return Ok(());
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8)
        .min(jobs.len());
    if workers == 1 {
        for path in &jobs {
            ensure_local_inode(path)?;
        }
        cache.seen.extend(jobs);
        return Ok(());
    }

    let next = std::sync::atomic::AtomicUsize::new(0);
    let failure: std::sync::Mutex<Option<anyhow::Error>> = std::sync::Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let next = &next;
            let failure = &failure;
            let jobs = &jobs;
            scope.spawn(move || {
                loop {
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if index >= jobs.len() {
                        break;
                    }
                    if failure.lock().map(|slot| slot.is_some()).unwrap_or(true) {
                        break;
                    }
                    if let Err(error) = ensure_local_inode(&jobs[index]) {
                        if let Ok(mut slot) = failure.lock() {
                            *slot = Some(error);
                        }
                        break;
                    }
                }
            });
        }
    });
    if let Some(error) = failure.into_inner().unwrap_or(None) {
        return Err(error);
    }
    cache.seen.extend(jobs);
    Ok(())
}

fn ensure_local_inode(path: &Path) -> anyhow::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".relink_tmp");
    let tmp_path = std::path::PathBuf::from(tmp);
    if tmp_path.exists() {
        std::fs::remove_file(&tmp_path)?;
    }
    std::fs::copy(path, &tmp_path)
        .with_context(|| format!("Failed to break hard link on {}", path.display()))?;
    std::fs::remove_file(path)?;
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Cache of paths already known to have a private inode, so a feature
/// block (`--vendor-spl`, `--fuck-lgsi`) and the per-image resign loop
/// don't both pay the [`ensure_local_inode`] copy cost on the same
/// image. On a 12 GiB `system.img` the second copy alone is ~30 s of
/// wasted I/O.
#[derive(Default)]
struct LocalInodeCache {
    seen: std::collections::HashSet<std::path::PathBuf>,
}

impl LocalInodeCache {
    fn ensure(&mut self, path: &Path) -> anyhow::Result<()> {
        if self.seen.contains(path) {
            return Ok(());
        }
        // If the on-disk file already has a private inode (link count
        // 1), no copy is needed — partitions extracted from
        // super_*.img by the auto-unpack stage land here, since super
        // extraction writes fresh files instead of hard-linking.
        if !is_hardlinked(path).unwrap_or(true) {
            self.seen.insert(path.to_path_buf());
            return Ok(());
        }
        ensure_local_inode(path)?;
        self.seen.insert(path.to_path_buf());
        Ok(())
    }
}

#[cfg(unix)]
fn is_hardlinked(path: &Path) -> anyhow::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path)?;
    Ok(m.nlink() > 1)
}

#[cfg(not(unix))]
fn is_hardlinked(_path: &Path) -> anyhow::Result<bool> {
    // Windows exposes `number_of_links` only behind the unstable
    // `windows_by_handle` feature, and pulling in `windows-sys` just
    // for `GetFileInformationByHandle` would dwarf the cost we're
    // trying to avoid. Be conservative and force the safe-side copy
    // on the first call; the `LocalInodeCache` then prevents the
    // second one, which is where the bulk of the redundancy lived.
    Ok(true)
}

/// Verify each `image_name` exists under `out_dir`, otherwise error with
/// a `feature_label`-flavoured message. Used by the `--boot-spl` /
/// `--vendor-spl` / `--fuck-lgsi` blocks of `run_resign_stage` to fail
/// fast when the patcher is asked to operate on partitions that the
/// preceding stages did not produce.
fn require_images_exist(
    feature_label: &str,
    out_dir: &Path,
    image_names: &[&str],
) -> anyhow::Result<()> {
    for name in image_names {
        let p = out_dir.join(name);
        if !p.exists() {
            return Err(anyhow::anyhow!(
                "{} requested but {} was not found under {}",
                feature_label,
                name,
                out_dir.display()
            ));
        }
    }
    Ok(())
}

/// Run [`LocalInodeCache::ensure`] on each `out_dir/image_name`. Both
/// `--vendor-spl` and `--fuck-lgsi` need this for two images each;
/// rolling it up into a single call keeps the patch blocks concise.
fn ensure_images_local(
    cache: &mut LocalInodeCache,
    out_dir: &Path,
    image_names: &[&str],
) -> anyhow::Result<()> {
    for name in image_names {
        cache.ensure(&out_dir.join(name))?;
    }
    Ok(())
}

/// Append `out_dir/image_name` to `images` if it isn't already listed by
/// basename. Prepared VBMeta images must reach the main loop so their final
/// descriptor bytes receive a refreshed authentication block, even when an
/// unrelated filter (e.g. `--rollback`) would otherwise omit them.
fn ensure_image_in_resign_list(images: &mut Vec<PathBuf>, out_dir: &Path, image_name: &str) {
    let already_listed = images.iter().any(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .map(|n| n == image_name)
            .unwrap_or(false)
    });
    if !already_listed {
        images.push(out_dir.join(image_name));
    }
}

fn rollback_record(from: u64, to: u64, applied: bool, reason: &str) -> ReportRollbackRecord {
    ReportRollbackRecord {
        from_unix: from,
        to_unix: to,
        from_iso: format_unix_to_iso8601_utc(from),
        to_iso: format_unix_to_iso8601_utc(to),
        applied,
        reason: reason.to_string(),
    }
}

/// Static description of an ext4-backed SPL flag (`--vendor-spl`,
/// `--system-spl`): the data image whose build.prop + AVB property get
/// bumped, and the owning VBMeta whose copy of the property follows.
struct ExtSplStep {
    flag: &'static str,
    partition: &'static str,
    image: &'static str,
    vbmeta: &'static str,
    property: &'static str,
    read_current: fn(&Path) -> anyhow::Result<Option<String>>,
    apply: fn(&Path, &Path, &str) -> anyhow::Result<SplMutationOutcome>,
}

const VENDOR_SPL_STEP: ExtSplStep = ExtSplStep {
    flag: "--vendor-spl",
    partition: "vendor",
    image: "vendor.img",
    vbmeta: "vbmeta.img",
    property: VENDOR_SPL_PROPERTY,
    read_current: crate::vendor_spl::read_vendor_avb_property,
    apply: apply_vendor_spl_mutation,
};

// --system-spl mirrors --vendor-spl on system.img + vbmeta_system.img. It,
// --fuck-lgsi, and --debloat can all mutate system.img; each only patches
// data and marks the partition dirty, so the deferred pass regenerates
// system.img's dm-verity exactly once for the combined edits.
const SYSTEM_SPL_STEP: ExtSplStep = ExtSplStep {
    flag: "--system-spl",
    partition: "system",
    image: "system.img",
    vbmeta: "vbmeta_system.img",
    property: SYSTEM_SPL_PROPERTY,
    read_current: crate::system_spl::read_system_avb_property,
    apply: apply_system_spl_mutation,
};

/// Resign-stage state [`prepare_vbmeta_mutation`] needs, borrowed for one
/// mutation step.
struct VbmetaPrep<'a> {
    out_dir: &'a Path,
    config: &'a ResignConfig,
    effective_rollback: Option<u64>,
    local_inode_cache: &'a mut LocalInodeCache,
    images: &'a mut Vec<PathBuf>,
    prepared_vbmeta: &'a mut BTreeMap<String, PreparedVbmetaResign>,
}

/// Apply one ext4-backed SPL bump as a data-only mutation (dm-verity is
/// regenerated later by the deferred pass). Records the outcome in
/// `report_slot` and returns `(old, new)` when the SPL actually changed.
fn run_ext_spl_step<S>(
    step: &ExtSplStep,
    new_spl: &str,
    prep: VbmetaPrep<'_>,
    dirty_partitions: &mut BTreeMap<String, PathBuf>,
    report_slot: &mut Option<ReportSplRecord>,
    events: &mut S,
) -> anyhow::Result<Option<(String, String)>>
where
    S: EventSink + ?Sized,
{
    let VbmetaPrep {
        out_dir,
        config,
        effective_rollback,
        local_inode_cache,
        images,
        prepared_vbmeta,
    } = prep;
    require_images_exist(step.flag, out_dir, &[step.image, step.vbmeta])?;
    ensure_images_local(local_inode_cache, out_dir, &[step.image, step.vbmeta])?;
    let image_path = out_dir.join(step.image);
    let vbmeta_path = out_dir.join(step.vbmeta);
    let will_change = (step.read_current)(&image_path)?
        .is_some_and(|current| crate::spl::is_newer_spl(new_spl, &current));
    if will_change {
        prepare_vbmeta_mutation(
            step.vbmeta,
            out_dir,
            config,
            effective_rollback,
            local_inode_cache,
            images,
            prepared_vbmeta,
        )?;
    }
    match (step.apply)(&image_path, &vbmeta_path, new_spl)? {
        SplMutationOutcome::Patched { old, new } => {
            message(
                events,
                MessageLevel::Info,
                format!(
                    "resign {}: {} {} -> {} (verity deferred)",
                    step.image, step.property, old, new
                ),
            );
            *report_slot = Some(ReportSplRecord {
                property: step.property.to_string(),
                from: Some(old.clone()),
                to: new.clone(),
                applied: true,
                reason: String::new(),
            });
            dirty_partitions.insert(step.partition.to_string(), image_path);
            // The VBMeta property patch leaves a stale signature behind; make
            // sure the resign loop picks it up even if another filter (e.g.
            // --rollback) narrowed the image list.
            ensure_image_in_resign_list(images, out_dir, step.vbmeta);
            Ok(Some((old, new)))
        }
        SplMutationOutcome::SkippedNotNewer { old, requested } => {
            message(
                events,
                MessageLevel::Warning,
                format!(
                    "resign {}: {} unchanged (requested {}, current {}); image re-signed",
                    step.image, step.property, requested, old
                ),
            );
            *report_slot = Some(ReportSplRecord {
                property: step.property.to_string(),
                from: Some(old.clone()),
                to: requested.clone(),
                applied: false,
                reason: format!("requested {requested} is not newer than current {old}"),
            });
            Ok(None)
        }
        SplMutationOutcome::NotFound => Err(anyhow::anyhow!(
            "{} has no {} property descriptor; cannot apply {}",
            step.image,
            step.property,
            step.flag
        )),
    }
}

/// After the resign loop rewrote `step.vbmeta`, re-read its SPL property and
/// fail if it no longer carries the value the mutation step wrote.
fn verify_ext_spl_after_resign(
    step: &ExtSplStep,
    filename: &str,
    out_path: &Path,
    expected_spl: &str,
) -> anyhow::Result<()> {
    if filename != step.vbmeta {
        return Ok(());
    }
    let actual = (step.read_current)(out_path)
        .with_context(|| format!("Failed to re-read {} SPL from {}", step.partition, filename))?;
    match actual.as_deref() {
        Some(value) if value == expected_spl => Ok(()),
        other => Err(anyhow::anyhow!(
            "Post-resign verification failed for {}: {} is {:?} but expected {:?}",
            filename,
            step.property,
            other,
            expected_spl
        )),
    }
}

/// Verify and re-sign a still-valid owning VBMeta before its first in-place
/// descriptor mutation. Later mutations reuse the same prepared marker; the
/// resign loop consumes it and authenticates the final descriptor bytes.
fn prepare_vbmeta_mutation(
    image_name: &str,
    out_dir: &Path,
    config: &ResignConfig,
    effective_rollback: Option<u64>,
    local_inode_cache: &mut LocalInodeCache,
    images: &mut Vec<PathBuf>,
    prepared: &mut BTreeMap<String, PreparedVbmetaResign>,
) -> anyhow::Result<()> {
    if prepared.contains_key(image_name) {
        return Ok(());
    }

    let image_path = out_dir.join(image_name);
    if !image_path.is_file() {
        return Err(anyhow::anyhow!(
            "cannot prepare missing VBMeta image {}",
            image_path.display()
        ));
    }
    local_inode_cache.ensure(&image_path)?;
    let marker = prepare_vbmeta_for_descriptor_mutation(
        &image_path,
        &config.key,
        config.algorithm.as_deref(),
        config.force,
        effective_rollback,
    )
    .with_context(|| format!("Failed to prepare {image_name} for descriptor mutation"))?;
    ensure_image_in_resign_list(images, out_dir, image_name);
    prepared.insert(image_name.to_string(), marker);
    Ok(())
}

/// Wrap an `apply_*_with_progress` call so the dm-verity SHA-256 walk
/// renders as an `ItemStarted` + throttled `ItemProgress` pair on the
/// resign stage.
///
/// `image_path` and `partition_name` are used to read the verity
/// total-bytes upfront (`data_block_size * data_blocks` from the
/// Hashtree descriptor). When the descriptor is missing or the read
/// fails, the function falls back to running the inner closure
/// without progress so a regen-skipped path still works.
///
/// Throttle: the inner closure receives a callback that fires per
/// 4 KiB block; we forward to `ItemProgress` only when the cumulative
/// delta crosses 16 MiB or hits the total. That cadence matches the
/// OTA apply pre-copy throttle and produces ~1 update per second on
/// real hardware.
fn run_with_verity_progress<S, F, R>(
    events: &mut S,
    item_label: &str,
    image_path: &Path,
    partition_name: &str,
    f: F,
) -> anyhow::Result<R>
where
    S: EventSink + ?Sized,
    F: FnOnce(Option<crate::avb_descriptor::VerityProgressCallback>) -> anyhow::Result<R>,
{
    // Probe the partition's expected verity data length so the bar
    // gets a determinate `total`. Treat any failure as "no progress
    // bar" rather than aborting the feature.
    let total_bytes = match read_hashtree_params(image_path, partition_name) {
        Ok(Some(params)) => params.image_size,
        _ => 0,
    };

    if total_bytes == 0 {
        return f(None);
    }

    // Defer the `ItemStarted` + initial `ItemProgress` emissions until
    // the first time the closure actually drives a progress tick. The
    // verity regen is the slow phase callers want a bar for, but the
    // closure may run substantial pre-work before reaching the
    // SHA-256 walk — `--fuck-lgsi` ext4-walks two images, parses the
    // html, walks the dex, writes the workspace JSON, and *blocks on
    // stdin Enter* before patching anything. Showing the bar at 0 B
    // while waiting for the user's edits misleads them into thinking
    // the regen has started already.
    const REPORT_EVERY: u64 = 16 * 1024 * 1024;
    let mut done: u64 = 0;
    let mut bytes_since_last_report: u64 = 0;
    let mut started = false;
    let item_label_owned = item_label.to_string();
    let mut tick = |delta: u64| {
        if !started {
            started = true;
            events.emit(ProgressEvent::ItemStarted {
                stage: StageKind::Resign,
                current: 1,
                total: 1,
                item: item_label_owned.clone(),
            });
            events.emit(ProgressEvent::ItemProgress {
                stage: StageKind::Resign,
                item: item_label_owned.clone(),
                done: 0,
                total: total_bytes,
                unit: ProgressUnit::Bytes,
            });
        }
        done = done.saturating_add(delta);
        bytes_since_last_report = bytes_since_last_report.saturating_add(delta);
        if bytes_since_last_report >= REPORT_EVERY || done >= total_bytes {
            events.emit(ProgressEvent::ItemProgress {
                stage: StageKind::Resign,
                item: item_label_owned.clone(),
                done,
                total: total_bytes,
                unit: ProgressUnit::Bytes,
            });
            bytes_since_last_report = 0;
        }
    };
    let result = f(Some(&mut tick))?;
    // Final tick at 100% in case the last batch didn't cross the
    // threshold. Skip when the closure returned without driving any
    // progress (e.g. `--fuck-lgsi` no-op early return) — no bar was
    // shown, no completion is needed.
    if started {
        events.emit(ProgressEvent::ItemProgress {
            stage: StageKind::Resign,
            item: item_label.to_string(),
            done: total_bytes,
            total: total_bytes,
            unit: ProgressUnit::Bytes,
        });
    }
    Ok(result)
}

fn materialize_file_with_fallback(
    src: &Path,
    dst: &Path,
) -> anyhow::Result<FileMaterializationMethod> {
    if let Some(parent) = dst.parent() {
        workspace_prepare_output_dir(parent)?;
    }

    if src == dst {
        return Ok(FileMaterializationMethod::Copy);
    }

    if dst.exists() {
        std::fs::remove_file(dst)?;
    }

    match std::fs::hard_link(src, dst) {
        Ok(()) => Ok(FileMaterializationMethod::HardLink),
        Err(_) => {
            std::fs::copy(src, dst)?;
            Ok(FileMaterializationMethod::Copy)
        }
    }
}

/// Copy all files from input directory to output that are not already present,
/// so the output mirrors the original firmware structure.
fn complete_output_from_input<S>(
    input: &Path,
    output: &Path,
    skip_repacked_super_chunks: bool,
    events: &mut S,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    let started = std::time::Instant::now();
    workspace_prepare_output_dir(output)?;
    // With `--repack` the super chunks were regenerated into the output; the
    // input's chunks are stale (and may be named after the logical partitions
    // when the OEM declared them that way), so they must not be copied back.
    let declared_super_chunks = if skip_repacked_super_chunks {
        super_chunk_filenames(input)
    } else {
        std::collections::HashSet::new()
    };
    let mut copied = 0usize;
    for entry in std::fs::read_dir(input)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let file_name = path.file_name().unwrap();
        let name_lower = file_name.to_string_lossy().to_ascii_lowercase();
        if name_lower.ends_with(".x") {
            continue;
        }
        if skip_repacked_super_chunks
            && (name_lower.starts_with("super_") || declared_super_chunks.contains(&name_lower))
        {
            continue;
        }
        let dst = output.join(file_name);
        if !dst.exists() {
            materialize_file_with_fallback(&path, &dst)?;
            copied += 1;
        }
    }
    if copied > 0 {
        message(
            events,
            MessageLevel::Info,
            format!("complete: {} input files copied", copied),
        );
    }
    message(
        events,
        MessageLevel::Info,
        format!("complete: {:.1}s", started.elapsed().as_secs_f64()),
    );
    Ok(())
}

fn move_file_across_drives(src: &Path, dst: &Path) -> anyhow::Result<()> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        // Cross-device rename fallback. Both OS constants happen to
        // be named "not on same device":
        //   * Windows `ERROR_NOT_SAME_DEVICE` = 17 (= 0x11)
        //   * Linux / *BSD / macOS `EXDEV`    = 18
        // The previous match listed `17` and `0x11` (same value, two
        // bases), missing Linux entirely — so a `/tmp` -> `/output`
        // rename across `tmpfs` and `ext4` failed instead of falling
        // back to copy+delete.
        Err(e) if matches!(e.raw_os_error(), Some(17) | Some(18)) => {
            std::fs::copy(src, dst)?;
            std::fs::remove_file(src)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// SHA-256 digest length expected by ChromeOS/Android payload
/// `PartitionInfo.hash` fields. Malformed digests of any other length
/// are rejected rather than compared (a truncated hash would otherwise
/// always mismatch, but the error would not identify the root cause).
const PAYLOAD_SHA256_LEN: usize = 32;

/// How a partition image's on-disk length relates to the payload
/// `PartitionInfo.size` (logical size).
///
/// Payload digests always cover exactly `expected_size` bytes. The policy
/// only governs whether a shorter/longer on-disk image is acceptable before
/// that logical hash is computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartitionSizePolicy {
    /// New / reconstructed targets must be exactly `expected_size` bytes.
    Exact,
    /// Old / source images may legitimately differ from the logical size:
    /// - shorter: missing tail is treated as implicit zeros when hashing
    /// - longer: only the first `expected_size` bytes are hashed; any physical
    ///   container tail past the logical size is ignored (e.g. Qualcomm MELF
    ///   trailer). Tail contents are not inspected.
    AllowSourceContainer,
}

/// Cap a remaining `u64` byte count to a buffer length without relying on
/// truncating `as usize` casts. Safe on 32-bit and 64-bit targets because
/// the result is always `<= buf_len`.
fn chunk_len(remaining: u64, buf_len: usize) -> usize {
    let cap = buf_len as u64;
    let n = remaining.min(cap);
    // `n <= cap == buf_len as u64`, and `buf_len` fits in `usize` by construction.
    usize::try_from(n).unwrap_or(buf_len)
}

/// Stream SHA-256 over exactly `logical_size` bytes of `path`.
///
/// When the file is shorter than `logical_size` and
/// [`PartitionSizePolicy::AllowSourceContainer`] is in effect, the missing
/// tail is hashed as implicit zeros (reconstructed split sources / sparse
/// bases). When the file is longer, only the first `logical_size` bytes are
/// hashed — any physical container tail past the logical size is ignored by
/// the digest.
fn stream_sha256_logical(
    path: &Path,
    logical_size: u64,
    size_policy: PartitionSizePolicy,
    mut progress: Option<&mut dyn FnMut(u64, u64)>,
) -> anyhow::Result<[u8; PAYLOAD_SHA256_LEN]> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("opening `{}` for SHA-256", path.display()))?;
    let file_len = file
        .metadata()
        .with_context(|| format!("reading size of `{}` for SHA-256", path.display()))?
        .len();

    if file_len < logical_size && size_policy == PartitionSizePolicy::Exact {
        anyhow::bail!(
            "`{}` is {} bytes but logical size is {} (exact size required)",
            path.display(),
            file_len,
            logical_size
        );
    }

    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
    let mut remaining = logical_size;
    let mut buf = vec![0u8; 1024 * 1024];
    let readable = std::cmp::min(file_len, logical_size);
    let mut read_left = readable;
    let mut done = 0u64;
    if let Some(callback) = progress.as_deref_mut() {
        callback(0, logical_size);
    }
    file.seek(SeekFrom::Start(0))
        .with_context(|| format!("seeking `{}` for SHA-256", path.display()))?;
    while read_left > 0 {
        let chunk = chunk_len(read_left, buf.len());
        file.read_exact(&mut buf[..chunk]).with_context(|| {
            format!(
                "reading `{}` for SHA-256 ({} bytes remaining of logical {})",
                path.display(),
                read_left,
                logical_size
            )
        })?;
        hasher.update(&buf[..chunk]);
        read_left -= chunk as u64;
        remaining -= chunk as u64;
        done += chunk as u64;
        if let Some(callback) = progress.as_deref_mut() {
            callback(done, logical_size);
        }
    }
    // Implicit zero padding for the logical tail (AllowSourceContainer only;
    // Exact already rejected shorter files above).
    while remaining > 0 {
        let chunk = chunk_len(remaining, buf.len());
        buf[..chunk].fill(0);
        hasher.update(&buf[..chunk]);
        remaining -= chunk as u64;
        done += chunk as u64;
        if let Some(callback) = progress.as_deref_mut() {
            callback(done, logical_size);
        }
    }

    let digest = hasher.finish();
    let mut out = [0u8; PAYLOAD_SHA256_LEN];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

/// Enforce on-disk size against the payload logical size under `size_policy`.
///
/// Called whenever `expected_size > 0`, including size-only metadata (empty
/// hash). Returns the observed file length for optional follow-on hashing.
fn enforce_partition_size_policy(
    path: &Path,
    expected_size: u64,
    label: &str,
    size_policy: PartitionSizePolicy,
) -> anyhow::Result<u64> {
    let file_len = std::fs::metadata(path)
        .with_context(|| format!("{label}: reading size of `{}`", path.display()))?
        .len();
    match size_policy {
        PartitionSizePolicy::Exact => {
            if file_len != expected_size {
                anyhow::bail!(
                    "{label}: image `{}` is {file_len} bytes, expected exact logical size {expected_size}",
                    path.display()
                );
            }
        }
        PartitionSizePolicy::AllowSourceContainer => {
            // Shorter sources are OK (hash path treats missing tail as zeros).
            // Longer containers are OK regardless of tail contents; only the
            // logical prefix is hashed when a digest is present.
        }
    }
    Ok(file_len)
}

/// Validate a partition image against a payload `PartitionInfo` size/hash
/// pair.
///
/// Semantics:
/// - `expected_size == 0` and empty `expected_hash`: metadata is absent → no-op.
/// - `expected_size > 0`: always enforce [`PartitionSizePolicy`], even when
///   the hash is empty (size-only metadata).
/// - Non-empty `expected_hash` with `expected_size == 0`: malformed metadata
///   (a digest without a logical size is not meaningful for payload images).
/// - Non-empty hashes must be exactly 32 bytes (SHA-256). When hashing, the
///   digest always covers exactly `expected_size` bytes.
///
/// `label` is included in every error for diagnostics (e.g.
/// `old partition \`system\``).
#[cfg(test)]
fn validate_partition_image_digest(
    path: &Path,
    expected_size: u64,
    expected_hash: &[u8],
    label: &str,
    size_policy: PartitionSizePolicy,
) -> anyhow::Result<()> {
    validate_partition_image_digest_inner(
        path,
        expected_size,
        expected_hash,
        label,
        size_policy,
        None,
    )
}

fn validate_partition_image_digest_inner(
    path: &Path,
    expected_size: u64,
    expected_hash: &[u8],
    label: &str,
    size_policy: PartitionSizePolicy,
    progress: Option<&mut dyn FnMut(u64, u64)>,
) -> anyhow::Result<()> {
    validate_partition_digest_metadata(expected_size, expected_hash, label)?;
    if expected_hash.is_empty() && expected_size == 0 {
        // Fully absent PartitionInfo metadata.
        return Ok(());
    }
    if !path.exists() {
        anyhow::bail!(
            "{label}: image `{}` is missing (cannot validate size={expected_size})",
            path.display()
        );
    }

    // Size is authoritative whenever declared, with or without a digest.
    debug_assert!(expected_size > 0);
    enforce_partition_size_policy(path, expected_size, label, size_policy)?;

    if expected_hash.is_empty() {
        // Size-only metadata: length policy already enforced.
        return Ok(());
    }

    let actual =
        stream_sha256_logical(path, expected_size, size_policy, progress).with_context(|| {
            format!(
                "{label}: streaming SHA-256 of `{}` (logical size {expected_size})",
                path.display()
            )
        })?;
    if actual.as_slice() != expected_hash {
        anyhow::bail!(
            "{label}: SHA-256 mismatch for `{}` (logical size {expected_size}): expected {}, got {}",
            path.display(),
            crate::avb_descriptor::hex_encode(expected_hash),
            crate::avb_descriptor::hex_encode(&actual)
        );
    }
    Ok(())
}

fn validate_partition_digest_metadata(
    expected_size: u64,
    expected_hash: &[u8],
    label: &str,
) -> anyhow::Result<()> {
    if !expected_hash.is_empty() && expected_size == 0 {
        anyhow::bail!(
            "{label}: malformed PartitionInfo metadata (non-empty digest with logical size 0)"
        );
    }
    if !expected_hash.is_empty() && expected_hash.len() != PAYLOAD_SHA256_LEN {
        anyhow::bail!(
            "{label}: malformed digest length {} (expected {PAYLOAD_SHA256_LEN} for SHA-256)",
            expected_hash.len()
        );
    }
    Ok(())
}

/// AOSP update_engine verifies the completed target partition first. The full
/// source partition is hashed only after a target mismatch so it can distinguish
/// a wrong base image from a faulty target reconstruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OtaPartitionDigest {
    Target,
    Source,
}

fn verify_target_before_source<F>(has_source_digest: bool, mut verify: F) -> anyhow::Result<()>
where
    F: FnMut(OtaPartitionDigest) -> anyhow::Result<()>,
{
    let target_error = match verify(OtaPartitionDigest::Target) {
        Ok(()) => return Ok(()),
        Err(error) => error,
    };
    if !has_source_digest {
        return Err(target_error);
    }

    match verify(OtaPartitionDigest::Source) {
        Ok(()) => Err(target_error)
            .context("OTA source digest matches; the applied target partition is invalid"),
        Err(source_error) => Err(source_error)
            .with_context(|| format!("OTA target verification also failed: {target_error:#}")),
    }
}

#[derive(Debug, Clone, Copy)]
struct PartitionDigestSpec<'a> {
    path: &'a Path,
    size: u64,
    hash: &'a [u8],
    label: &'a str,
    size_policy: PartitionSizePolicy,
}

fn verify_applied_partition_digests_with_event_progress<S>(
    events: &mut S,
    current: usize,
    total: usize,
    partition_name: &str,
    target: PartitionDigestSpec<'_>,
    source: PartitionDigestSpec<'_>,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    verify_target_before_source(!source.hash.is_empty(), |kind| match kind {
        OtaPartitionDigest::Target => validate_partition_image_digest_with_event_progress(
            events,
            OtaDigestProgress {
                current,
                total,
                item: &format!("{partition_name}: verifying target digest"),
            },
            target.path,
            target.size,
            target.hash,
            target.label,
            target.size_policy,
        ),
        OtaPartitionDigest::Source => validate_partition_image_digest_with_event_progress(
            events,
            OtaDigestProgress {
                current,
                total,
                item: &format!("{partition_name}: diagnosing source digest"),
            },
            source.path,
            source.size,
            source.hash,
            source.label,
            source.size_policy,
        ),
    })
}

/// Validate one OTA partition digest with its own visible, determinate item.
///
/// Payload application reports 100% before the mandatory post-apply SHA-256
/// scan begins. Emitting a different item here makes renderers retire the
/// completed apply bar immediately and show the verification work separately.
#[derive(Debug, Clone, Copy)]
struct OtaDigestProgress<'a> {
    current: usize,
    total: usize,
    item: &'a str,
}

fn validate_partition_image_digest_with_event_progress<S>(
    events: &mut S,
    progress: OtaDigestProgress<'_>,
    path: &Path,
    expected_size: u64,
    expected_hash: &[u8],
    label: &str,
    size_policy: PartitionSizePolicy,
) -> anyhow::Result<()>
where
    S: EventSink + ?Sized,
{
    let item = progress.item.to_string();
    let mut started = false;
    let mut last_emitted_pct: Option<u64> = None;
    let mut callback = |done: u64, progress_total: u64| {
        if !started {
            started = true;
            events.emit(ProgressEvent::ItemStarted {
                stage: StageKind::Apply,
                current: progress.current,
                total: progress.total,
                item: item.clone(),
            });
        }
        let pct = if progress_total == 0 {
            100
        } else {
            done.saturating_mul(100) / progress_total
        };
        let final_tick = progress_total > 0 && done == progress_total;
        if last_emitted_pct == Some(pct) && !final_tick {
            return;
        }
        last_emitted_pct = Some(pct);
        events.emit(ProgressEvent::ItemProgress {
            stage: StageKind::Apply,
            item: item.clone(),
            done,
            total: progress_total,
            unit: ProgressUnit::Bytes,
        });
    };

    validate_partition_image_digest_inner(
        path,
        expected_size,
        expected_hash,
        label,
        size_policy,
        Some(&mut callback),
    )
}

/// Collect caller-owned secondary inputs that must not be wiped by an
/// `--output` that equals / contains / is nested under them. Covers OTA
/// zips, an existing on-disk signing key path, LGSI config, debloat list,
/// and `--plus` DBP paths. Built-in key specs (`testkey_rsa*`) are not
/// filesystem paths and are ignored. Does not stage or delete any of
/// these files — the guard only refuses destructive output overlap.
fn collect_secondary_protected_paths(
    ota_zips: Option<&[PathBuf]>,
    resign: Option<&ResignConfig>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(zips) = ota_zips {
        for zip in zips {
            if !zip.as_os_str().is_empty() {
                out.push(zip.clone());
            }
        }
    }
    if let Some(config) = resign {
        // Key may be an embedded testkey name or a PEM path. Only protect
        // paths that look like real filesystem locations (exist, or contain
        // a separator / extension that is not a bare testkey token).
        let key = config.key.as_str();
        if !key.is_empty() {
            let key_path = Path::new(key);
            let looks_like_path = key_path.is_absolute()
                || key.contains('/')
                || key.contains('\\')
                || key_path.extension().is_some()
                || key_path.exists();
            if looks_like_path {
                out.push(key_path.to_path_buf());
            }
        }
        if let Some(FuckLgsiMode::Config(path)) = config.fuck_lgsi.as_ref() {
            out.push(path.clone());
        }
        if let Some(crate::debloat::DebloatMode::ListFile(path)) = config.debloat.as_ref() {
            out.push(path.clone());
        }
        for plus in &config.plus {
            out.push(plus.clone());
        }
    }
    out
}

/// Compute the absolute, lexically-normalised form of `path` for
/// the overlap test in `assert_safe_to_wipe`.
///
/// Uses `std::path::absolute` **unconditionally** so both the
/// non-existent output directory and the existing input directory
/// share the same representation (CWD-rooted, `.`/`..` collapsed,
/// no `\\?\` verbatim prefix). `canonicalize` was tempting — it
/// resolves symlinks — but on Windows it returns `\\?\` verbatim
/// paths while `std::path::absolute` returns plain `C:\…`, and
/// mixing the two in `starts_with` produced false-negatives that
/// defeated the safety guard.
///
/// Symlink resolution is not required here: the guard is a
/// defence against typos / accidental overlap, not against
/// adversarial directory layouts, and a user with the rights to
/// symlink the output into their own input has already accepted
/// the wipe.
fn normalise_for_compare(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Component strings of a path, used for the overlap comparisons below.
fn path_component_strs(path: &Path) -> Vec<String> {
    path.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect()
}

/// Compare two path components for equality. Windows file systems are
/// case-insensitive, so `C:\Foo` and `C:\foo` name the same directory and
/// must compare equal; otherwise the wipe guard below could be defeated by a
/// mere case difference. Other platforms compare exactly.
#[cfg(windows)]
fn path_component_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[cfg(not(windows))]
fn path_component_eq(a: &str, b: &str) -> bool {
    a == b
}

/// `a` and `b` refer to the same path, comparing components with
/// platform-appropriate case sensitivity.
fn paths_equal(a: &Path, b: &Path) -> bool {
    let (ca, cb) = (path_component_strs(a), path_component_strs(b));
    ca.len() == cb.len()
        && ca
            .iter()
            .zip(cb.iter())
            .all(|(x, y)| path_component_eq(x, y))
}

/// `haystack` lies at or beneath `prefix` (i.e. `prefix` is an ancestor of
/// `haystack`, or they are equal), comparing components with
/// platform-appropriate case sensitivity. Mirrors `Path::starts_with` but
/// case-folds on Windows.
fn path_starts_with(haystack: &Path, prefix: &Path) -> bool {
    let (h, p) = (path_component_strs(haystack), path_component_strs(prefix));
    h.len() >= p.len() && p.iter().zip(h.iter()).all(|(x, y)| path_component_eq(x, y))
}

/// Refuse to `remove_dir_all` an output directory that overlaps a
/// user-provided input / workspace path. Catches the case where a
/// typo or absolute-path confusion makes the pipeline blow away
/// the very firmware tree it's supposed to be reading from. Both
/// paths are canonicalised before comparison so cosmetic
/// differences (`./foo` vs `foo/`) don't slip through.
fn assert_safe_to_wipe(target: &Path, protected: &[&Path]) -> anyhow::Result<()> {
    let target = normalise_for_compare(target);
    assert_not_system_anchor(&target)?;
    assert_disposable_existing_dir(&target)?;
    for p in protected {
        let candidate = normalise_for_compare(p);
        if paths_equal(&target, &candidate) {
            anyhow::bail!(
                "refusing to recursively delete `{}`: it is the same as protected input `{}`",
                target.display(),
                candidate.display()
            );
        }
        if path_starts_with(&target, &candidate) {
            anyhow::bail!(
                "refusing to recursively delete `{}`: it lives inside protected input `{}`",
                target.display(),
                candidate.display()
            );
        }
        if path_starts_with(&candidate, &target) {
            anyhow::bail!(
                "refusing to recursively delete `{}`: protected input `{}` lives inside it",
                target.display(),
                candidate.display()
            );
        }
    }
    Ok(())
}

/// Refuse to wipe a filesystem root, the user's home directory, or the
/// current working directory (or any of its ancestors). None of these can
/// be a sensible pipeline output, and a stray `--output .` / `--output ~`
/// would otherwise erase them.
fn assert_not_system_anchor(target: &Path) -> anyhow::Result<()> {
    if target.parent().is_none() {
        anyhow::bail!(
            "refusing to recursively delete `{}`: it is a filesystem root",
            target.display()
        );
    }
    if let Some(home) = std::env::home_dir() {
        if paths_equal(target, &normalise_for_compare(&home)) {
            anyhow::bail!(
                "refusing to recursively delete `{}`: it is the home directory",
                target.display()
            );
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if path_starts_with(&normalise_for_compare(&cwd), target) {
            anyhow::bail!(
                "refusing to recursively delete `{}`: it contains the current working directory",
                target.display()
            );
        }
    }
    Ok(())
}

/// An existing, non-empty output directory is only wiped when it looks like
/// something DynoBox produced: every pipeline output carries partition
/// images, a rawprogram XML, the resign report, or the sealed manifest at
/// its top level. Anything else is most likely a mistyped `--output`
/// pointing at unrelated user data, so bail instead of deleting it.
fn assert_disposable_existing_dir(target: &Path) -> anyhow::Result<()> {
    let entries = match std::fs::read_dir(target) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) if !target.is_dir() => {
            anyhow::bail!(
                "output path `{}` exists but is not a directory ({e})",
                target.display()
            )
        }
        Err(e) => {
            return Err(e).with_context(|| format!("Failed to list {}", target.display()));
        }
    };
    let mut empty = true;
    for entry in entries.flatten() {
        empty = false;
        if is_dynobox_output_marker(&entry.file_name().to_string_lossy()) {
            return Ok(());
        }
    }
    if empty {
        return Ok(());
    }
    anyhow::bail!(
        "refusing to recursively delete `{}`: it is not empty and does not look like a DynoBox \
         output (no .img / rawprogram XML / {} / {} at its top level). Remove it yourself or \
         choose a new or empty output directory",
        target.display(),
        crate::integrity::REPORT_FILE_NAME,
        crate::integrity::MANIFEST_FILE_NAME,
    )
}

fn is_dynobox_output_marker(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".img")
        || (lower.starts_with("rawprogram") && lower.ends_with(".xml"))
        || name == crate::integrity::REPORT_FILE_NAME
        || name == crate::integrity::MANIFEST_FILE_NAME
}

fn assert_integrity_key_outside_input(
    integrity_key: Option<&Path>,
    input: &Path,
) -> anyhow::Result<()> {
    let Some(integrity_key) = integrity_key else {
        return Ok(());
    };
    let key = normalise_for_compare(integrity_key);
    let input = normalise_for_compare(input);
    if path_starts_with(&key, &input) {
        anyhow::bail!(
            "integrity private key `{}` must live outside firmware input `{}` so it cannot be copied into the output",
            key.display(),
            input.display()
        );
    }
    Ok(())
}

fn validate_integrity_signing_key(integrity_key: Option<&Path>) -> anyhow::Result<()> {
    if let Some(integrity_key) = integrity_key {
        crate::integrity_signature::integrity_signing_key_id(integrity_key).with_context(|| {
            format!(
                "invalid manifest-signing private key at {}",
                integrity_key.display()
            )
        })?;
    }
    Ok(())
}

fn recreate_dir(dir: &Path) -> anyhow::Result<PathBuf> {
    if dir.exists() {
        std::fs::remove_dir_all(dir)?;
    }
    std::fs::create_dir_all(dir)?;
    Ok(dir.to_path_buf())
}

/// `recreate_dir` variant that runs `assert_safe_to_wipe` first so a
/// user-supplied output directory equal to / containing / contained
/// by the input directory aborts before the destructive
/// `remove_dir_all`. The pipeline entries (unpack, apply, resign,
/// repack) use this; internal stage dirs (workspace, repack stage)
/// stay on the plain `recreate_dir` since their paths are derived
/// from a process-private temp root.
fn recreate_dir_safe(dir: &Path, protected: &[&Path]) -> anyhow::Result<PathBuf> {
    assert_safe_to_wipe(dir, protected)?;
    recreate_dir(dir)
}

pub(crate) fn create_pipeline_temp_root(final_output_dir: &Path) -> anyhow::Result<TempDir> {
    if let Some(parent) = final_output_dir.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
            return Ok(tempfile::Builder::new()
                .prefix("dynobox-stage-")
                .tempdir_in(parent)?);
        }
    }

    Ok(tempfile::Builder::new()
        .prefix("dynobox-stage-")
        .tempdir()?)
}

/// Bytes as GiB, for human-readable stage summaries.
fn gibibytes(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

fn message<S>(events: &mut S, level: MessageLevel, text: String)
where
    S: EventSink + ?Sized,
{
    events.emit(ProgressEvent::Message { level, text });
}

#[cfg(test)]
#[path = "pipeline_tests.rs"]
mod tests;
