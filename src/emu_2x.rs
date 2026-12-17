// Licensed under the Apache-2.0 license

//! Caliptra 2.x: the core emulator and the MCU subsystem emulator.

use std::cell::RefCell;
use std::rc::Rc;

use caliptra_api::SocManager;
use caliptra_api_types::{
    DeviceLifecycle, Fuses, SecurityState, DEFAULT_CPTRA_OBF_KEY, DEFAULT_CSR_HMAC_KEY,
};
use caliptra_emu_periph::MailboxRequester;
use caliptra_hw_model::{
    BootParams, ExitStatus, HwModel, InitParams, ModelEmulated, ModelError, TrngMode,
};
use caliptra_hw_model_types::{EtrngResponse, RandomEtrngResponses, RandomNibbles};
use caliptra_image_types::ImageManifest;
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha2::{Digest, Sha384};
use wasm_bindgen::prelude::*;
use zerocopy::{FromBytes, IntoBytes};

use crate::boot::{Boot, Firmware, StatusPause, MFG_FLAG_GENERATE_IDEVID_CSR};
use crate::fuse_config::FuseConfig;
#[cfg(test)]
use crate::test_asset;
use crate::{format_keyvault_json, parse_pk_hash, SharedBuffer};

/// Write the SoC interface's debug service request register. 2.0 names it
/// `ss_dbg_manuf_service_reg_req`; 2.1 renamed it `ss_dbg_service_reg_req`
/// (same bits).
macro_rules! write_ss_dbg_service_reg_req {
    ($soc_ifc:expr, $f:expr) => {{
        #[cfg(feature = "caliptra-2-0")]
        $soc_ifc.ss_dbg_manuf_service_reg_req().write($f);
        #[cfg(not(feature = "caliptra-2-0"))]
        $soc_ifc.ss_dbg_service_reg_req().write($f);
    }};
}

/// Extract vendor public key hash from a Caliptra FW image manifest.
fn vendor_pk_hash_from_fw(fw: &[u8]) -> Option<[u8; 48]> {
    let (manifest, _) = ImageManifest::ref_from_prefix(fw).ok()?;
    let hash = Sha384::digest(manifest.preamble.vendor_pub_key_info.as_bytes());
    Some(hash.into())
}

/// The vendor and owner PK hashes of a firmware bundle as JSON
/// (`{"vendor_pk_hash": hex, "owner_pk_hash": hex}`, the format of
/// defaults.json), or `undefined` if the bundle cannot be parsed.
#[wasm_bindgen]
pub fn fw_pk_hashes(fw: &[u8]) -> Option<String> {
    let hex = |h: &[u8]| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let (manifest, _) = ImageManifest::ref_from_prefix(fw).ok()?;
    let vendor = Sha384::digest(manifest.preamble.vendor_pub_key_info.as_bytes());
    let owner = Sha384::digest(manifest.preamble.owner_pub_keys.as_bytes());
    Some(format!(
        "{{\"vendor_pk_hash\":\"{}\",\"owner_pk_hash\":\"{}\"}}",
        hex(&vendor),
        hex(&owner)
    ))
}

/// The key of the HMAC-SHA-512 tag on the IDevID CSR envelope, as bytes. The
/// emulator uses caliptra-sw's default; on hardware it is a secret built into
/// the silicon and shared with the manufacturer's signing service, which
/// checks the tag before certifying the CSRs.
#[wasm_bindgen]
pub fn csr_hmac_key() -> Vec<u8> {
    DEFAULT_CSR_HMAC_KEY
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect()
}

/// Read all Caliptra fuse registers from a SocManager and return as JSON.
fn read_fuse_registers_json(mgr: &mut impl SocManager) -> String {
    use std::fmt::Write;
    let mut json = String::from("{");
    let mut first = true;

    macro_rules! fuse_array {
        ($mgr:expr, $name:expr, $accessor:ident, $count:expr) => {
            for i in 0..$count {
                if !first {
                    json.push(',');
                }
                first = false;
                let val: u32 = $mgr.soc_ifc().$accessor().at(i).read();
                let _ = write!(json, "\"{}[{}]\":\"0x{:08x}\"", $name, i, val);
            }
        };
    }
    macro_rules! fuse_scalar {
        ($mgr:expr, $name:expr, $accessor:ident) => {
            if !first {
                json.push(',');
            }
            #[allow(unused_assignments)]
            {
                first = false;
            }
            let val: u32 = $mgr.soc_ifc().$accessor().read().into();
            let _ = write!(json, "\"{}\":\"0x{:08x}\"", $name, val);
        };
    }

    fuse_array!(mgr, "fuse_vendor_pk_hash", fuse_vendor_pk_hash, 12);
    fuse_scalar!(mgr, "fuse_ecc_revocation", fuse_ecc_revocation);
    fuse_scalar!(mgr, "fuse_fmc_key_manifest_svn", fuse_fmc_key_manifest_svn);
    fuse_array!(mgr, "fuse_runtime_svn", fuse_runtime_svn, 4);
    fuse_scalar!(
        mgr,
        "fuse_anti_rollback_disable",
        fuse_anti_rollback_disable
    );
    fuse_array!(mgr, "fuse_idevid_cert_attr", fuse_idevid_cert_attr, 24);
    fuse_array!(mgr, "fuse_idevid_manuf_hsm_id", fuse_idevid_manuf_hsm_id, 4);
    fuse_scalar!(mgr, "fuse_lms_revocation", fuse_lms_revocation);
    fuse_scalar!(mgr, "fuse_mldsa_revocation", fuse_mldsa_revocation);
    fuse_scalar!(mgr, "fuse_soc_stepping_id", fuse_soc_stepping_id);
    fuse_array!(
        mgr,
        "fuse_manuf_dbg_unlock_token",
        fuse_manuf_dbg_unlock_token,
        16
    );
    fuse_scalar!(mgr, "fuse_pqc_key_type", fuse_pqc_key_type);
    fuse_array!(mgr, "fuse_soc_manifest_svn", fuse_soc_manifest_svn, 4);
    fuse_scalar!(mgr, "fuse_soc_manifest_max_svn", fuse_soc_manifest_max_svn);

    json.push('}');
    json
}

/// Hand the firmware to a ROM that is ready for it, as `HwModel::boot` does:
/// through the recovery interface in subsystem mode, else through the mailbox.
pub(crate) fn start_upload(
    model: &mut ModelEmulated,
    firmware: &Firmware,
) -> Result<(), ModelError> {
    const FIRMWARE_LOAD: u32 = 0x4657_4C44;
    const RI_DOWNLOAD_FIRMWARE: u32 = 0x5249_4644;
    // The 2.2 runtime waits for the SoC to end the measurement stash before
    // it takes commands.
    #[cfg(feature = "caliptra-2-2")]
    model.assert_end_of_stash();
    if model.soc_ifc().cptra_hw_config().read().subsystem_mode_en() {
        model.put_firmware_in_rri(
            &firmware.fw,
            firmware.soc_manifest.as_deref(),
            firmware.mcu_fw.as_deref(),
        )?;
        model.start_mailbox_execute(RI_DOWNLOAD_FIRMWARE, &[])
    } else {
        model.start_mailbox_execute(FIRMWARE_LOAD, &firmware.fw)
    }
}

/// The Caliptra emulator, exposed to JavaScript via wasm-bindgen.
#[wasm_bindgen]
pub struct CaliptraEmulator {
    model: ModelEmulated,
    log_buffer: SharedBuffer,
    total_steps: u64,
    boot: Boot,
    pause: StatusPause<u32>,
}

#[wasm_bindgen]
impl CaliptraEmulator {
    /// Create a new emulator instance, with Caliptra out of reset. The boot
    /// itself runs in `step`: the ROM starts, hands over the IDevID CSR if
    /// asked to, and takes the firmware.
    ///
    /// # Arguments
    /// * `rom` - The ROM binary image (96KB expected)
    /// * `vendor_pk_hash_hex` - Vendor PK hash as 96-char hex string (or empty for zeros)
    /// * `owner_pk_hash_hex` - Owner PK hash as 96-char hex string (or empty for zeros)
    /// * `fw_image` - Optional firmware image bundle (serialized ImageBundle).
    ///   Without it Caliptra stays in the ROM (see `load_firmware`)
    /// * `soc_manifest` - Optional SoC manifest (authorization manifest bytes)
    /// * `lifecycle` - Device lifecycle: "unprovisioned", "manufacturing", or "production"
    /// * `subsystem_mode` - Whether to boot the emulator in subsystem mode
    /// * `ocp_lock` - Whether to enable OCP lock
    /// * `mcu_fw` - Optional MCU firmware image for subsystem mode
    /// * `debug_intent` - Whether to set the debug intent strap
    /// * `fuses_json` - Fuse overrides (see `FuseConfig`), or empty
    /// * `gen_idevid_csr` - Set the GENERATE_IDEVID_CSR manufacturing flag
    ///   before boot, and collect the IDevID CSR envelope the ROM then hands
    ///   over (see `idevid_csr_envelope`)
    #[wasm_bindgen(constructor)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rom: &[u8],
        vendor_pk_hash_hex: &str,
        owner_pk_hash_hex: &str,
        fw_image: Option<Vec<u8>>,
        soc_manifest: Option<Vec<u8>>,
        lifecycle: &str,
        subsystem_mode: bool,
        ocp_lock: bool,
        mcu_fw: Option<Vec<u8>>,
        debug_intent: bool,
        fuses_json: &str,
        gen_idevid_csr: bool,
    ) -> Result<CaliptraEmulator, JsValue> {
        console_error_panic_hook::set_once();

        // Parse PK hashes
        let vendor_pk_hash =
            parse_pk_hash(vendor_pk_hash_hex).map_err(|e| JsValue::from_str(&e))?;
        let owner_pk_hash = parse_pk_hash(owner_pk_hash_hex).map_err(|e| JsValue::from_str(&e))?;

        let fuse_config = FuseConfig::from_json(fuses_json).map_err(|e| JsValue::from_str(&e))?;

        // OCP LOCK was added in Caliptra 2.1.
        #[cfg(feature = "caliptra-2-0")]
        let _ = ocp_lock;

        let log_buffer = SharedBuffer(Rc::new(RefCell::new(Vec::new())));

        let device_lifecycle = match lifecycle.to_lowercase().as_str() {
            "unprovisioned" => DeviceLifecycle::Unprovisioned,
            "manufacturing" => DeviceLifecycle::Manufacturing,
            "production" => DeviceLifecycle::Production,
            _ => DeviceLifecycle::Manufacturing,
        };

        // Use a fixed seed for deterministic TRNG in the browser
        let trng_seed: u64 = 42;
        let itrng_nibbles: Box<dyn Iterator<Item = u8> + Send> =
            Box::new(RandomNibbles(StdRng::seed_from_u64(trng_seed)));
        let etrng_responses: Box<dyn Iterator<Item = EtrngResponse> + Send> =
            Box::new(RandomEtrngResponses(StdRng::seed_from_u64(trng_seed)));

        let mut fuses = Fuses {
            vendor_pk_hash,
            owner_pk_hash,
            life_cycle: device_lifecycle,
            debug_locked: debug_intent,
            ..Default::default()
        };
        fuse_config
            .apply_to_fuses(&mut fuses)
            .map_err(|e| JsValue::from_str(&e))?;

        let security_state = *SecurityState::default()
            .set_device_lifecycle(device_lifecycle)
            .set_debug_locked(debug_intent);

        let init_params = InitParams {
            rom,
            fuses,
            log_writer: Box::new(log_buffer.clone()),
            security_state,
            subsystem_mode,
            #[cfg(not(feature = "caliptra-2-0"))]
            ocp_lock_en: ocp_lock,
            cptra_obf_key: DEFAULT_CPTRA_OBF_KEY,
            csr_hmac_key: DEFAULT_CSR_HMAC_KEY,
            itrng_nibbles,
            etrng_responses,
            trng_mode: Some(TrngMode::Internal),
            random_sram_puf: false,
            trace_path: None,
            soc_user: MailboxRequester::SocUser(1),
            debug_intent,
            ..Default::default()
        };

        let mut model = caliptra_hw_model::ModelEmulated::new_unbooted(init_params)
            .map_err(|e| JsValue::from_str(&format!("Failed to create emulator: {e}")))?;

        // The ROM starts its watchdog if debug is locked. Without firmware,
        // Caliptra stays in the ROM for as long as the user likes.
        const NO_TIMEOUT_CYCLES: u64 = 1 << 48;
        let wdt_timeout_cycles = match fw_image {
            Some(_) => BootParams::default().wdt_timeout_cycles,
            None => NO_TIMEOUT_CYCLES,
        };
        model
            .boot(BootParams {
                initial_dbg_manuf_service_reg: if gen_idevid_csr {
                    MFG_FLAG_GENERATE_IDEVID_CSR
                } else {
                    0
                },
                wdt_timeout_cycles,
                ..Default::default()
            })
            .map_err(|e| JsValue::from_str(&format!("Failed to start Caliptra: {e}")))?;

        let firmware = fw_image.map(|fw| Firmware {
            fw,
            soc_manifest,
            mcu_fw,
        });
        Ok(CaliptraEmulator {
            model,
            log_buffer,
            total_steps: 0,
            boot: Boot::new(gen_idevid_csr, firmware),
            pause: StatusPause::new(),
        })
    }

    /// Load the firmware into an emulator created without `fw_image`, which
    /// stays in the ROM and takes the ROM's mailbox commands until then. The
    /// ROM takes the firmware during the next calls to `step`, once it is ready
    /// and no mailbox command is running. If that fails, `boot_error` says why.
    /// The runtime is up once `ready_for_runtime` returns true.
    ///
    /// `soc_manifest` and `mcu_fw` are used in subsystem mode only.
    ///
    /// Fails without side effects if the emulator was already given firmware.
    /// A bundle the ROM rejects is a fatal error: create a new emulator.
    pub fn load_firmware(
        &mut self,
        fw: Vec<u8>,
        soc_manifest: Option<Vec<u8>>,
        mcu_fw: Option<Vec<u8>>,
    ) -> Result<(), JsValue> {
        self.boot
            .load(Firmware {
                fw,
                soc_manifest,
                mcu_fw,
            })
            .map_err(|e| JsValue::from_str(&e))
    }

    /// What the ROM sent the SoC when the emulator was created with
    /// `gen_idevid_csr`: the IDevID CSR envelope (the ECC and ML-DSA CSRs and
    /// their HMAC). `undefined` until then, and without `gen_idevid_csr`.
    pub fn idevid_csr_envelope(&self) -> Option<Vec<u8>> {
        self.boot.idevid_csr.clone()
    }

    /// Step the emulator by `n` clock cycles, or until the status chosen with
    /// `set_pause_status` is reached. Returns true if the emulator is still
    /// running (has not exited).
    pub fn step(&mut self, n: u32) -> bool {
        self.pause.paused = false;
        for _ in 0..n {
            self.boot.advance(&mut self.model);
            self.model.step();
            self.total_steps += 1;
            if self
                .pause
                .check(|at| self.model.soc_ifc().cptra_boot_status().read() == at)
            {
                break;
            }
        }
        !self.model.output().exit_requested()
    }

    /// Choose the boot status (a CPTRA_BOOT_STATUS value) that stops `step`,
    /// or `undefined` for none. Each time Caliptra reports the status, `step`
    /// returns right after that cycle and `paused_at_status` returns true; the
    /// next `step` carries on. A status that is already set does not count.
    ///
    /// `mailbox_execute` does not stop at the status.
    pub fn set_pause_status(&mut self, status: Option<u32>) {
        self.pause.set(status, |at| {
            self.model.soc_ifc().cptra_boot_status().read() == at
        });
    }

    /// Whether the last `step` stopped at the status chosen with
    /// `set_pause_status`. False once another status is chosen.
    pub fn paused_at_status(&self) -> bool {
        self.pause.paused
    }

    /// Get accumulated UART output text since the last call to this method.
    pub fn get_uart_output(&mut self) -> String {
        self.model.output().take(usize::MAX)
    }

    /// Peek at accumulated UART output without consuming it.
    pub fn peek_uart_output(&mut self) -> String {
        self.model.output().peek().to_string()
    }

    /// Get the full log buffer contents (includes timestamped UART + system messages).
    pub fn get_log(&mut self) -> String {
        let bytes = self.log_buffer.0.borrow().clone();
        self.log_buffer.0.borrow_mut().clear();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Get the total number of steps executed so far.
    pub fn total_steps(&self) -> u64 {
        self.total_steps
    }

    /// Whether the runtime has started and takes mailbox commands
    /// (CPTRA_FLOW_STATUS.ready_for_runtime).
    pub fn ready_for_runtime(&mut self) -> bool {
        self.model
            .soc_ifc()
            .cptra_flow_status()
            .read()
            .ready_for_runtime()
    }

    /// Check if the emulator has signaled an exit (pass or fail).
    pub fn has_exited(&mut self) -> bool {
        self.model.output().exit_requested()
    }

    /// Check if the emulator exited with a PASS status.
    pub fn passed(&mut self) -> bool {
        self.model.output().exit_status() == Some(ExitStatus::Passed)
    }

    /// Why the boot stopped before the ROM had taken the firmware, or
    /// `undefined` if it did not. Set during `step`.
    pub fn boot_error(&self) -> Option<String> {
        self.boot.error.clone()
    }

    /// Execute a mailbox command.
    ///
    /// Sends a raw mailbox command with the given opcode and request payload,
    /// steps the emulator until the command completes, and returns the raw
    /// response bytes. The request payload should include the MailboxReqHeader
    /// (4-byte checksum) if the firmware expects it.
    ///
    /// Returns the response bytes on success, or a JS error string on failure.
    pub fn mailbox_execute(
        &mut self,
        cmd: u32,
        request: &[u8],
    ) -> Result<Option<Vec<u8>>, JsValue> {
        self.model
            .mailbox_execute(cmd, request)
            .map_err(|e| JsValue::from_str(&format!("Mailbox error: {e:?}")))
    }

    /// Start a mailbox command without waiting for it to finish. Call
    /// `step` until `mailbox_busy()` is false, then `mailbox_finish` for the
    /// response. Lets the page keep updating during long commands (the
    /// software ML-DSA commands on 1.x take tens of millions of cycles).
    ///
    /// Fails if the mailbox is in use, as it is while the ROM takes the firmware.
    pub fn mailbox_start(&mut self, cmd: u32, request: &[u8]) -> Result<(), JsValue> {
        self.model
            .start_mailbox_execute(cmd, request)
            .map_err(|e| JsValue::from_str(&format!("Mailbox error: {e:?}")))
    }

    /// Whether the command started by `mailbox_start` is still executing.
    pub fn mailbox_busy(&mut self) -> bool {
        self.model.soc_mbox().status().read().status().cmd_busy()
    }

    /// Finish the command started by `mailbox_start` and return its response.
    pub fn mailbox_finish(&mut self) -> Result<Option<Vec<u8>>, JsValue> {
        self.model
            .finish_mailbox_execute()
            .map_err(|e| JsValue::from_str(&format!("Mailbox error: {e:?}")))
    }

    /// Set the production debug unlock request bit in ss_dbg_service_reg_req.
    /// Must be called before sending PRODUCTION_AUTH_DEBUG_UNLOCK_REQ.
    pub fn set_prod_dbg_unlock_req(&mut self, val: bool) {
        write_ss_dbg_service_reg_req!(self.model.soc_ifc(), |w| w.prod_dbg_unlock_req(val));
    }

    /// Set the manufacturing debug unlock request bit in ss_dbg_service_reg_req.
    /// The ROM reads it once, early in its boot, so set it before the first
    /// `step` of an emulator created without `fw_image`. The ROM then waits
    /// for MANUF_DEBUG_UNLOCK_REQ_TOKEN.
    pub fn set_manuf_dbg_unlock_req(&mut self, val: bool) {
        write_ss_dbg_service_reg_req!(self.model.soc_ifc(), |w| w.manuf_dbg_unlock_req(val));
    }

    /// Whether the ROM accepted the manufacturing debug unlock token.
    pub fn manuf_dbg_unlock_success(&mut self) -> bool {
        #[cfg(feature = "caliptra-2-0")]
        let rsp = self.model.soc_ifc().ss_dbg_manuf_service_reg_rsp().read();
        #[cfg(not(feature = "caliptra-2-0"))]
        let rsp = self.model.soc_ifc().ss_dbg_service_reg_rsp().read();
        rsp.manuf_dbg_unlock_success()
    }

    /// Get all Caliptra fuse register values as a JSON object.
    pub fn get_fuse_registers(&mut self) -> String {
        read_fuse_registers_json(&mut self.model)
    }

    /// Get current Caliptra firmware error register values as JSON.
    /// Returns an object with `cptra_fw_error_fatal`, `cptra_fw_error_non_fatal`,
    /// and `cptra_fw_extended_error_info` (array of 8 u32s).
    pub fn get_error_registers(&mut self) -> String {
        let soc_ifc = self.model.soc_ifc();
        let fatal: u32 = soc_ifc.cptra_fw_error_fatal().read();
        let non_fatal: u32 = soc_ifc.cptra_fw_error_non_fatal().read();
        let mut ext = [0u32; 8];
        for (i, slot) in ext.iter_mut().enumerate() {
            *slot = soc_ifc.cptra_fw_extended_error_info().at(i).read();
        }
        format!(
            "{{\"cptra_fw_error_fatal\":\"0x{:08x}\",\"cptra_fw_error_non_fatal\":\"0x{:08x}\",\"cptra_fw_extended_error_info\":[{}]}}",
            fatal,
            non_fatal,
            ext.iter()
                .map(|v| format!("\"0x{:08x}\"", v))
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    /// Get a snapshot of the Caliptra Key Vault as JSON.
    /// Returns an object with `keys` (24 hex strings, 64 bytes each),
    /// `key_control` (24 hex u32s), `pcrs` (32 hex strings, 48 bytes each),
    /// and `pcr_control` (32 hex u32s).
    pub fn get_keyvault(&mut self) -> String {
        format_keyvault_json(self.model.key_vault_snapshot())
    }
}

// ---------------------------------------------------------------------------
// MCU Emulator (combined Caliptra + MCU subsystem)
// ---------------------------------------------------------------------------

/// The MCU emulator wrapping both Caliptra and MCU CPUs, exposed to JavaScript.
#[wasm_bindgen]
pub struct McuEmulator {
    model: mcu_hw_model::ModelEmulated,
    log_buffer: SharedBuffer,
    total_steps: u64,
    otp_log: Vec<String>,
    otp_logging_enabled: bool,
    /// For how many cycles in a row `step_watching_mailbox` has seen
    /// Caliptra's mailbox idle.
    mailbox_idle_cycles: u32,
    pause: StatusPause<McuPauseStatus>,
}

/// A status that `McuEmulator::step` can stop at.
#[derive(Clone, Copy)]
enum McuPauseStatus {
    /// Caliptra's CPTRA_BOOT_STATUS.
    Caliptra(u32),
    /// The MCU ROM's checkpoint, the low half of the MCI's FW_FLOW_STATUS.
    Checkpoint(u16),
    /// An MCU boot milestone bit, from the high half of FW_FLOW_STATUS.
    Milestone(u16),
}

impl McuPauseStatus {
    fn is_at(self, model: &mut mcu_hw_model::ModelEmulated) -> bool {
        use mcu_hw_model::McuHwModel;
        match self {
            Self::Caliptra(status) => {
                model
                    .caliptra_soc_manager()
                    .soc_ifc()
                    .cptra_boot_status()
                    .read()
                    == status
            }
            Self::Checkpoint(status) => model.mci_boot_checkpoint() == status,
            Self::Milestone(bit) => u16::from(model.mci_boot_milestones()) & bit != 0,
        }
    }
}

#[wasm_bindgen]
impl McuEmulator {
    /// Create a new MCU emulator instance.
    ///
    /// # Arguments
    /// * `caliptra_rom` - The Caliptra ROM binary
    /// * `caliptra_fw` - The Caliptra firmware bundle
    /// * `soc_manifest` - The SoC authorization manifest
    /// * `mcu_rom` - The MCU ROM binary
    /// * `mcu_firmware` - The MCU runtime firmware
    #[wasm_bindgen(constructor)]
    pub fn new(
        caliptra_rom: &[u8],
        caliptra_fw: &[u8],
        soc_manifest: &[u8],
        mcu_rom: &[u8],
        mcu_firmware: &[u8],
        debug_intent: bool,
        fuses_json: &str,
    ) -> Result<McuEmulator, JsValue> {
        console_error_panic_hook::set_once();

        let fuse_config = FuseConfig::from_json(fuses_json).map_err(|e| JsValue::from_str(&e))?;

        let log_buffer = SharedBuffer(Rc::new(RefCell::new(Vec::new())));

        let trng_seed: u64 = 42;
        let itrng_nibbles: Box<dyn Iterator<Item = u8> + Send> =
            Box::new(RandomNibbles(StdRng::seed_from_u64(trng_seed)));
        let etrng_responses: Box<dyn Iterator<Item = EtrngResponse> + Send> =
            Box::new(RandomEtrngResponses(StdRng::seed_from_u64(trng_seed)));

        // Build OTP memory ourselves so it is the single source of truth.
        // OTP partitions run from 0 to the end of the LIFE_CYCLE partition
        // (0xe98 in 2.2, 0xe88 in 2.1, 0xcd8 in 2.0).
        let otp_size = mcu_registers_generated::fuses::LIFE_CYCLE_BYTE_OFFSET
            + mcu_registers_generated::fuses::LIFE_CYCLE_BYTE_SIZE;
        let mut otp = vec![0u8; otp_size];

        // Apply user-supplied fuse overrides. The PQC key type goes in through
        // init_params below.
        fuse_config
            .apply_to_otp(&mut otp)
            .map_err(|e| JsValue::from_str(&e))?;

        let vendor_pqc_type = match fuse_config.fuse_pqc_key_type {
            Some(3) => caliptra_image_types::FwVerificationPqcKeyType::LMS,
            _ => caliptra_image_types::FwVerificationPqcKeyType::MLDSA,
        };

        let init_params = mcu_hw_model::InitParams {
            caliptra_rom,
            caliptra_firmware: caliptra_fw,
            soc_manifest,
            mcu_rom,
            mcu_firmware,
            otp_memory: Some(&otp),
            // vendor_pk_hash: model writes vendor_pk_hash from FW manifest into
            // VENDOR_HASHES_MANUF partition. Pass FW-derived hash so it stays
            // consistent with the firmware.
            vendor_pk_hash: vendor_pk_hash_from_fw(caliptra_fw),
            vendor_pqc_type: Some(vendor_pqc_type),
            log_writer: Box::new(log_buffer.clone()),
            debug_intent,
            itrng_nibbles,
            etrng_responses,
            random_sram_puf: false,
            check_booted_to_runtime: false,
            #[cfg(not(feature = "caliptra-2-0"))]
            ocp_lock_en: true,
            // Record the MCU's exit request (e.g. on a ROM fatal error) and
            // halt the MCU instead of terminating the host process.
            capture_mcu_exit: true,
            // Route Caliptra's UART into the model's output alongside the MCU's.
            caliptra_uart_to_output: true,
            // Record OTP DAI commands for the OTP log panel.
            log_otp_dai: true,
            // Everything else (OTP controller register offsets, prod debug
            // unlock straps, flash/network boot, ...) follows the upstream
            // caliptra-mcu-sw emulator defaults.
            ..Default::default()
        };

        let mut model = {
            use mcu_hw_model::McuHwModel;
            mcu_hw_model::ModelEmulated::new_unbooted(init_params)
                .map_err(|e| JsValue::from_str(&format!("Failed to create MCU emulator: {e}")))?
        };

        // Enable CPU stepping (equivalent to boot() without waiting for completion)
        {
            use mcu_hw_model::McuHwModel;
            model
                .boot()
                .map_err(|e| JsValue::from_str(&format!("Failed to boot MCU emulator: {e}")))?;
        }

        let _ = {
            use mcu_hw_model::McuHwModel;
            model.read_otp_memory()
        };

        Ok(McuEmulator {
            model,
            log_buffer,
            total_steps: 0,
            otp_log: Vec::new(),
            otp_logging_enabled: true,
            mailbox_idle_cycles: 0,
            pause: StatusPause::new(),
        })
    }

    /// Step both CPUs by `n` clock cycles, or until the status chosen with
    /// `set_pause_status` is reached. Returns the number of steps taken.
    pub fn step(&mut self, n: u32) -> u32 {
        use mcu_hw_model::McuHwModel;
        self.pause.paused = false;
        let mut taken = 0u32;
        for _ in 0..n {
            self.model.step();
            self.total_steps += 1;
            taken += 1;
            // Drain DAI log per step so step numbers are accurate
            if self.otp_logging_enabled {
                let entries = self.model.take_otp_dai_log();
                for entry in entries {
                    self.otp_log
                        .push(format!("[step {}] {}", self.total_steps, entry));
                }
            }
            if self.pause.check(|at| at.is_at(&mut self.model)) {
                break;
            }
        }
        // If logging is disabled, drain & discard so the buffer doesn't grow
        if !self.otp_logging_enabled {
            let _ = self.model.take_otp_dai_log();
        }
        taken
    }

    /// Choose the status that stops `step`: a Caliptra boot status (a
    /// CPTRA_BOOT_STATUS value), else an MCU ROM checkpoint, else an MCU boot
    /// milestone bit (the halves of the MCI's FW_FLOW_STATUS). Without any,
    /// `step` does not stop. Each time the firmware reaches the status, `step`
    /// returns right after that cycle, with both CPUs stopped, and
    /// `paused_at_status` returns true; the next `step` carries on. A status
    /// that is already set does not count.
    ///
    /// `mailbox_execute` does not stop at the status.
    pub fn set_pause_status(
        &mut self,
        caliptra: Option<u32>,
        checkpoint: Option<u16>,
        milestone: Option<u16>,
    ) {
        let status = caliptra
            .map(McuPauseStatus::Caliptra)
            .or(checkpoint.map(McuPauseStatus::Checkpoint))
            .or(milestone.map(McuPauseStatus::Milestone));
        self.pause.set(status, |at| at.is_at(&mut self.model));
    }

    /// Whether the last `step` or `step_watching_mailbox` stopped at the
    /// status chosen with `set_pause_status`. False once another is chosen.
    pub fn paused_at_status(&self) -> bool {
        self.pause.paused
    }

    /// Get accumulated UART output text since the last call.
    pub fn get_uart_output(&mut self) -> String {
        use mcu_hw_model::McuHwModel;
        self.model.output().take(usize::MAX)
    }

    /// Get the full log buffer contents.
    pub fn get_log(&mut self) -> String {
        let bytes = self.log_buffer.0.borrow().clone();
        self.log_buffer.0.borrow_mut().clear();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Get total steps executed.
    pub fn total_steps(&self) -> u64 {
        self.total_steps
    }

    /// The status the MCU passed when it asked the emulator to exit (it does
    /// this on a fatal ROM/runtime error), or `undefined` while it is running.
    /// After an exit the MCU is halted; Caliptra keeps running.
    pub fn mcu_exit_status(&self) -> Option<i32> {
        use mcu_hw_model::McuHwModel;
        self.model.mcu_exit_status()
    }

    /// Whether the MCU ROM has finished its boot flow (the
    /// FIRMWARE_BOOT_FLOW_COMPLETE boot milestone), after which it jumps to
    /// the MCU runtime. Until then the ROM is using Caliptra's mailbox, and
    /// stops with a fatal error if it finds the mailbox taken.
    pub fn mcu_rom_boot_complete(&mut self) -> bool {
        use mcu_hw_model::McuHwModel;
        const FIRMWARE_BOOT_FLOW_COMPLETE: u16 = 1 << 7;
        u16::from(self.model.mci_boot_milestones()) & FIRMWARE_BOOT_FLOW_COMPLETE != 0
    }

    /// Steps `n` cycles like `step`, watching Caliptra's mailbox, and
    /// returns for how many cycles in a row (over this and earlier calls) it
    /// has been idle. The MCU shares the mailbox with the page; this is how
    /// the page waits for the MCU to be done with it.
    pub fn step_watching_mailbox(&mut self, n: u32) -> u32 {
        use mcu_hw_model::McuHwModel;
        // Mailbox commands last thousands of cycles, so sampling this often
        // sees every one.
        const SAMPLE_CYCLES: u32 = 64;
        let mut left = n;
        while left > 0 {
            let chunk = self.step(left.min(SAMPLE_CYCLES));
            left -= chunk;
            let idle = self
                .model
                .caliptra_soc_manager()
                .soc_mbox()
                .status()
                .read()
                .mbox_fsm_ps()
                .mbox_idle();
            self.mailbox_idle_cycles = if idle {
                self.mailbox_idle_cycles.saturating_add(chunk)
            } else {
                0
            };
            if self.pause.paused {
                break;
            }
        }
        self.mailbox_idle_cycles
    }

    /// Whether Caliptra's runtime has started and takes mailbox commands
    /// (CPTRA_FLOW_STATUS.ready_for_runtime).
    pub fn ready_for_runtime(&mut self) -> bool {
        use mcu_hw_model::McuHwModel;
        self.model
            .caliptra_soc_manager()
            .soc_ifc()
            .cptra_flow_status()
            .read()
            .ready_for_runtime()
    }

    /// Execute a Caliptra mailbox command from the SoC side.
    pub fn mailbox_execute(
        &mut self,
        cmd: u32,
        request: &[u8],
    ) -> Result<Option<Vec<u8>>, JsValue> {
        use mcu_hw_model::McuHwModel;
        // Retry with stepping — the mailbox may be temporarily locked by Caliptra RT
        for attempt in 0..10 {
            match self.model.caliptra_mailbox_execute(cmd, request) {
                Ok(result) => return Ok(result),
                Err(caliptra_hw_model::ModelError::UnableToLockMailbox) if attempt < 9 => {
                    // Step the emulator to let Caliptra release the lock
                    for _ in 0..100_000 {
                        self.model.step();
                        self.total_steps += 1;
                        if self.otp_logging_enabled {
                            let entries = self.model.take_otp_dai_log();
                            for entry in entries {
                                self.otp_log
                                    .push(format!("[step {}] {}", self.total_steps, entry));
                            }
                        }
                    }
                }
                Err(e) => return Err(JsValue::from_str(&format!("Mailbox error: {e:?}"))),
            }
        }
        Err(JsValue::from_str(
            "Mailbox error: UnableToLockMailbox after retries",
        ))
    }

    /// Whether the MCU runtime has started and takes commands on the MCU
    /// mailbox (the FIRMWARE_MAILBOX_READY boot milestone).
    pub fn mcu_mailbox_ready(&mut self) -> bool {
        use mcu_hw_model::McuHwModel;
        const FIRMWARE_MAILBOX_READY: u16 = 1 << 9;
        u16::from(self.model.mci_boot_milestones()) & FIRMWARE_MAILBOX_READY != 0
    }

    /// Start a command on the MCU mailbox (MCI mailbox 0), which the MCU
    /// runtime answers. `request` starts with its checksum. Call `step` until
    /// `mcu_mailbox_busy()` is false, then `mcu_mailbox_finish`. If the MCU
    /// halts (`mcu_exit_status`), the command stays busy.
    ///
    /// Fails, without touching the mailbox, if the runtime does not take
    /// commands yet, if the previous command was not finished, or if the
    /// request does not fit in the mailbox (2 MiB). Steps the emulator while
    /// the mailbox is locked, and fails after 40M cycles.
    pub fn mcu_mailbox_start(&mut self, cmd: u32, request: &[u8]) -> Result<(), JsValue> {
        use mcu_hw_model::McuHwModel;
        const MAILBOX_SIZE: usize = 2 * 1024 * 1024;
        if !self.mcu_mailbox_ready() {
            return Err(JsValue::from_str(
                "MCU mailbox error: the MCU runtime does not take commands yet",
            ));
        }
        if self.mcu_mailbox_in_use() {
            return Err(JsValue::from_str(
                "MCU mailbox error: the previous command has not finished",
            ));
        }
        if request.len() > MAILBOX_SIZE {
            return Err(JsValue::from_str(
                "MCU mailbox error: the request is larger than the mailbox",
            ));
        }
        self.model
            .start_mailbox_execute(cmd, request)
            .map_err(|e| JsValue::from_str(&format!("MCU mailbox error: {e}")))
    }

    /// Whether the command started by `mcu_mailbox_start` is still executing.
    /// False if there is none.
    pub fn mcu_mailbox_busy(&mut self) -> bool {
        use mcu_hw_model::McuHwModel;
        // The status also reads as busy while no command is executing.
        self.mcu_mailbox_in_use() && self.model.cmd_status().cmd_busy()
    }

    /// Finish the command started by `mcu_mailbox_start`: return its response
    /// and release the mailbox, also if the MCU reported a failure. The MCU
    /// gives no reason for one. Fails if no command was started or it is still
    /// executing; the latter can be finished later.
    pub fn mcu_mailbox_finish(&mut self) -> Result<Option<Vec<u8>>, JsValue> {
        use mcu_hw_model::McuHwModel;
        if !self.mcu_mailbox_in_use() || self.mcu_mailbox_busy() {
            return Err(JsValue::from_str("MCU mailbox error: no finished command"));
        }
        self.model
            .finish_mailbox_execute()
            .map_err(|e| JsValue::from_str(&format!("MCU mailbox error: {e}")))
    }

    /// Whether a command started on the MCU mailbox has not been finished.
    fn mcu_mailbox_in_use(&mut self) -> bool {
        use mcu_hw_model::{McuHwModel, McuManager};
        self.model
            .mcu_manager()
            .with_mbox0(|mbox| mbox.mbox_execute().read().execute())
    }

    /// Set the production debug unlock request bit in ss_dbg_service_reg_req.
    pub fn set_prod_dbg_unlock_req(&mut self, val: bool) {
        use mcu_hw_model::McuHwModel;
        write_ss_dbg_service_reg_req!(self.model.caliptra_soc_manager().soc_ifc(), |w| w
            .prod_dbg_unlock_req(val));
    }

    /// Set the manufacturing debug unlock request bit in ss_dbg_service_reg_req.
    pub fn set_manuf_dbg_unlock_req(&mut self, val: bool) {
        use mcu_hw_model::McuHwModel;
        write_ss_dbg_service_reg_req!(self.model.caliptra_soc_manager().soc_ifc(), |w| w
            .manuf_dbg_unlock_req(val));
    }

    /// Get all Caliptra fuse register values as a JSON object.
    pub fn get_fuse_registers(&mut self) -> String {
        use mcu_hw_model::McuHwModel;
        read_fuse_registers_json(&mut self.model.caliptra_soc_manager())
    }

    /// Get the raw OTP memory contents.
    pub fn get_otp_memory(&mut self) -> Vec<u8> {
        use mcu_hw_model::McuHwModel;
        self.model.read_otp_memory()
    }

    /// Enable or disable OTP DAI operation logging.
    pub fn set_otp_logging(&mut self, enabled: bool) {
        self.otp_logging_enabled = enabled;
        if !enabled {
            self.otp_log.clear();
        }
    }

    /// Get and clear the OTP change log entries.
    pub fn get_otp_log(&mut self) -> String {
        let log = self.otp_log.join("\n");
        self.otp_log.clear();
        log
    }

    /// Get current Caliptra and MCI firmware error register values as JSON.
    /// Returns `cptra_fw_error_fatal`, `cptra_fw_error_non_fatal`,
    /// `cptra_fw_extended_error_info` (8 u32s), `mci_fw_error_fatal`,
    /// `mci_fw_error_non_fatal`, and `mci_fw_extended_error_info` (8 u32s).
    pub fn get_error_registers(&mut self) -> String {
        use mcu_hw_model::McuHwModel;
        let (cptra_fatal, cptra_non_fatal, cptra_ext) = {
            let mut soc_mgr = self.model.caliptra_soc_manager();
            let soc_ifc = soc_mgr.soc_ifc();
            let f: u32 = soc_ifc.cptra_fw_error_fatal().read();
            let nf: u32 = soc_ifc.cptra_fw_error_non_fatal().read();
            let mut ext = [0u32; 8];
            for (i, slot) in ext.iter_mut().enumerate() {
                *slot = soc_ifc.cptra_fw_extended_error_info().at(i).read();
            }
            (f, nf, ext)
        };
        let (mci_fatal, mci_non_fatal, mci_ext) = {
            use mcu_hw_model::McuManager;
            let mut mcu_mgr = self.model.mcu_manager();
            let mci = mcu_mgr.mci();
            let f: u32 = mci.fw_error_fatal().read();
            let nf: u32 = mci.fw_error_non_fatal().read();
            let mut ext = [0u32; 8];
            for (i, slot) in ext.iter_mut().enumerate() {
                *slot = mci.fw_extended_error_info().at(i).read();
            }
            (f, nf, ext)
        };
        let fmt_arr = |arr: &[u32; 8]| {
            arr.iter()
                .map(|v| format!("\"0x{:08x}\"", v))
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            "{{\"cptra_fw_error_fatal\":\"0x{:08x}\",\"cptra_fw_error_non_fatal\":\"0x{:08x}\",\"cptra_fw_extended_error_info\":[{}],\"mci_fw_error_fatal\":\"0x{:08x}\",\"mci_fw_error_non_fatal\":\"0x{:08x}\",\"mci_fw_extended_error_info\":[{}]}}",
            cptra_fatal, cptra_non_fatal, fmt_arr(&cptra_ext),
            mci_fatal, mci_non_fatal, fmt_arr(&mci_ext)
        )
    }

    /// Get a snapshot of the Caliptra Key Vault as JSON. Same shape as
    /// `CaliptraEmulator::get_keyvault`.
    pub fn get_keyvault(&mut self) -> String {
        use mcu_hw_model::McuHwModel;
        self.model
            .key_vault_snapshot()
            .map(format_keyvault_json)
            .unwrap_or_else(|| "null".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // The emulators share process-wide state (e.g. caliptra-sw's SS MCI
    // offset, which the MCU model sets through an environment variable on
    // native targets), so the boot tests must not run concurrently.
    static EMULATOR_LOCK: Mutex<()> = Mutex::new(());

    /// Caliptra and the MCU share one UART stream, so lines they print at the
    /// same time interleave character by character. Treat `needle` as seen if
    /// it appears verbatim or as an in-order subsequence of a short window.
    fn uart_seen(uart: &str, needle: &str) -> bool {
        if uart.contains(needle) {
            return true;
        }
        let hay = uart.as_bytes();
        let pat = needle.as_bytes();
        let max_span = pat.len() * 4;
        (0..hay.len()).filter(|&i| hay[i] == pat[0]).any(|start| {
            let mut j = 0;
            for &b in &hay[start..hay.len().min(start + max_span)] {
                if b == pat[j] {
                    j += 1;
                    if j == pat.len() {
                        return true;
                    }
                }
            }
            false
        })
    }

    #[test]
    fn test_caliptra_emulator_boots() {
        let _guard = EMULATOR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let rom = std::fs::read(test_asset("default-rom.bin")).expect("default-rom.bin");
        let fw = std::fs::read(test_asset("default-fw.bin")).expect("default-fw.bin");
        let soc_manifest =
            std::fs::read(test_asset("default-soc-manifest.bin")).expect("soc-manifest");
        let mcu_fw = std::fs::read(test_asset("default-mcu-fw.bin")).expect("mcu-fw");

        let mut emu = CaliptraEmulator::new(
            &rom,
            "",
            "",
            Some(fw),
            Some(soc_manifest),
            "unprovisioned",
            true,
            true,
            Some(mcu_fw),
            false,
            "",
            false,
        )
        .expect("Failed to create Caliptra emulator");

        // Step a bit — should not panic
        for _ in 0..10 {
            emu.step(1000);
        }
        assert!(emu.total_steps() == 10_000);

        // Exercise get_keyvault — must not panic and should be valid JSON
        let kv = emu.get_keyvault();
        assert!(kv.starts_with("{"));
        assert!(kv.contains("\"keys\""));
        let parsed: serde_json::Value =
            serde_json::from_str(&kv).expect("get_keyvault() returned invalid JSON");
        assert_eq!(parsed["keys"].as_array().unwrap().len(), 24);
        assert_eq!(parsed["pcrs"].as_array().unwrap().len(), 32);
    }

    /// An emulator created without firmware stays in the ROM until
    /// `load_firmware`, which works once. Covers both ways the ROM takes
    /// firmware.
    #[test]
    fn test_load_firmware_after_boot() {
        let _guard = EMULATOR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let asset = |name| std::fs::read(test_asset(name)).expect(name);
        let fw = asset("default-fw.bin");
        let soc_manifest = asset("default-soc-manifest.bin");
        let mcu_fw = asset("default-mcu-runtime.bin");
        for subsystem_mode in [true, false] {
            let mut emu = CaliptraEmulator::new(
                &asset("default-rom.bin"),
                "",
                "",
                None,
                None,
                "unprovisioned",
                subsystem_mode,
                subsystem_mode,
                None,
                false,
                "",
                false,
            )
            .unwrap();
            emu.step(30_000_000);
            assert!(!emu.ready_for_runtime());
            emu.load_firmware(fw.clone(), Some(soc_manifest.clone()), Some(mcu_fw.clone()))
                .unwrap();
            emu.step(60_000_000);
            assert_eq!(emu.boot_error(), None);
            assert!(emu.ready_for_runtime(), "subsystem_mode {subsystem_mode}");
        }
    }

    /// `step` stops in the cycle in which the firmware reports the chosen
    /// status, and carries on from there.
    #[test]
    fn test_pause_at_status() {
        let _guard = EMULATOR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let asset = |name| std::fs::read(test_asset(name)).expect(name);
        for subsystem_mode in [true, false] {
            let mut emu = CaliptraEmulator::new(
                &asset("default-rom.bin"),
                "",
                "",
                Some(asset("default-fw.bin")),
                Some(asset("default-soc-manifest.bin")),
                "unprovisioned",
                subsystem_mode,
                subsystem_mode,
                Some(asset("default-mcu-runtime.bin")),
                false,
                "",
                false,
            )
            .unwrap();
            crate::boot::tests::check_pause_at_status(&mut emu);
        }

        let mut emu = McuEmulator::new(
            &asset("default-rom.bin"),
            &asset("default-fw.bin"),
            &asset("default-soc-manifest.bin"),
            &asset("default-mcu-rom.bin"),
            &asset("default-mcu-runtime.bin"),
            false,
            "",
        )
        .unwrap();
        // In boot order: the MCU ROM's CaliptraBootGoAsserted, Caliptra's
        // KatComplete and RtReadyForCommands, and the MCU runtime's
        // FIRMWARE_MAILBOX_READY.
        for (name, caliptra, checkpoint, milestone) in [
            ("boot go", None, Some(193), None),
            ("KATs", Some(387), None, None),
            ("runtime", Some(0x600), None, None),
            ("MCU mailbox", None, None, Some(1 << 9)),
        ] {
            emu.set_pause_status(caliptra, checkpoint, milestone);
            while !emu.paused_at_status() {
                assert!(emu.total_steps() < 150_000_000, "{name} not reached");
                emu.step(1_000_000);
                assert_eq!(emu.mcu_exit_status(), None);
            }
            assert_eq!(emu.step(1000), 1000, "stopped again at {name}");
        }
    }

    #[test]
    fn test_mcu_emulator_boots_and_steps() {
        let _guard = EMULATOR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let caliptra_rom = std::fs::read(test_asset("default-rom.bin")).expect("default-rom.bin");
        let caliptra_fw = std::fs::read(test_asset("default-fw.bin")).expect("default-fw.bin");
        let soc_manifest =
            std::fs::read(test_asset("default-soc-manifest.bin")).expect("soc-manifest.bin");
        let mcu_rom =
            std::fs::read(test_asset("default-mcu-rom.bin")).expect("default-mcu-rom.bin");
        // The default SoC manifest authorizes the real MCU runtime (see
        // build-wasm.sh), so boot with that rather than the placeholder.
        let mcu_fw =
            std::fs::read(test_asset("default-mcu-runtime.bin")).expect("default-mcu-runtime.bin");

        let mut emu = McuEmulator::new(
            &caliptra_rom,
            &caliptra_fw,
            &soc_manifest,
            &mcu_rom,
            &mcu_fw,
            false,
            "",
        )
        .expect("Failed to create MCU emulator");

        // Step through boot — 50k steps per batch like the browser does
        // Browser runs many frames, so test with lots of steps
        // Step in browser-sized batches until the MCU runtime reaches its
        // main loop (about 60M cycles), failing fast on any fatal error.
        const MILESTONES: [&str; 4] = [
            "[mcu-rom] Hello from ROM",
            "[rt] RT listening for mailbox commands",
            "[mcu-rom] Jumping to firmware",
            "[mcu-runtime] Entering main loop.",
        ];
        // Once the milestones appear, keep running for a while: the MCU
        // runtime and Caliptra keep exchanging mailbox commands after the
        // main loop starts, and a failure there halts the MCU.
        const SETTLE_STEPS: u64 = 40_000_000;
        let mut booted_at = None;
        let mut uart = String::new();
        assert!(!emu.mcu_rom_boot_complete());
        while emu.total_steps() < 150_000_000 + SETTLE_STEPS {
            emu.step(1_000_000);
            uart.push_str(&emu.get_uart_output());
            let errs = emu.get_error_registers();
            let fatal = !errs.contains("\"mci_fw_error_fatal\":\"0x00000000\"")
                || !errs.contains("\"cptra_fw_error_fatal\":\"0x00000000\"")
                || emu.mcu_exit_status().is_some()
                || uart.contains("MCU fatal error");
            if fatal {
                panic!(
                    "fatal error after {} steps (MCU exit status {:?}): {errs}\nUART tail:\n{}",
                    emu.total_steps(),
                    emu.mcu_exit_status(),
                    &uart[uart.len().saturating_sub(4000)..]
                );
            }
            if booted_at.is_none() && MILESTONES.iter().all(|m| uart_seen(&uart, m)) {
                booted_at = Some(emu.total_steps());
                assert!(
                    emu.mcu_rom_boot_complete(),
                    "the MCU runtime is up but the ROM's boot-complete milestone is not set"
                );
            }
            if booted_at.is_some_and(|at| emu.total_steps() >= at + SETTLE_STEPS) {
                return;
            }
        }
        let missing: Vec<_> = MILESTONES.iter().filter(|m| !uart_seen(&uart, m)).collect();
        panic!(
            "boot milestones not reached after {} steps: {missing:?}\nUART tail:\n{}",
            emu.total_steps(),
            &uart[uart.len().saturating_sub(4000)..]
        );
    }
}

/// Emulation speed benchmarks: the native counterpart of
/// tests/bench/boot-bench.mjs. Run with
/// `cargo test --release bench_ -- --ignored --nocapture --test-threads 1`.
#[cfg(test)]
mod bench {
    use super::*;
    use std::time::Instant;

    const CHUNK: u32 = 50_000;
    const MAX_CYCLES: u64 = 400_000_000;
    /// Cycles to time after boot, with the firmware waiting for commands.
    const AFTER_CYCLES: u32 = 10_000_000;

    /// Times `AFTER_CYCLES` more cycles with `step`, then prints the result.
    fn finish(name: &str, create_s: f64, boot: Instant, cycles: u64, mut step: impl FnMut(u32)) {
        let step_s = boot.elapsed().as_secs_f64();
        let after = Instant::now();
        for _ in 0..AFTER_CYCLES / CHUNK {
            step(CHUNK);
        }
        eprintln!(
            "{} {name:8} boot {:.2} s  (create {create_s:.2} s, step {step_s:.2} s: {:.2}M cycles at {:.2} MHz)  after boot {:.2} MHz",
            crate::CALIPTRA_RELEASE,
            create_s + step_s,
            cycles as f64 / 1e6,
            cycles as f64 / step_s / 1e6,
            AFTER_CYCLES as f64 / after.elapsed().as_secs_f64() / 1e6,
        );
    }

    /// Caliptra core with the subsystem boot flow, until the runtime takes
    /// mailbox commands.
    #[test]
    #[ignore]
    fn bench_caliptra_boot() {
        let read = |name| std::fs::read(test_asset(name)).expect(name);
        let fw = read("default-fw.bin");
        let hashes: serde_json::Value =
            serde_json::from_str(&fw_pk_hashes(&fw).expect("firmware manifest")).unwrap();
        let start = Instant::now();
        let mut emu = CaliptraEmulator::new(
            &read("default-rom.bin"),
            hashes["vendor_pk_hash"].as_str().unwrap(),
            hashes["owner_pk_hash"].as_str().unwrap(),
            Some(fw),
            Some(read("default-soc-manifest.bin")),
            "production",
            true,
            true,
            Some(read("default-mcu-runtime.bin")),
            false,
            "",
            false,
        )
        .expect("Failed to create Caliptra emulator");
        let create_s = start.elapsed().as_secs_f64();
        let start = Instant::now();
        let mut uart = String::new();
        while !uart.contains("listening for mailbox commands") {
            assert!(emu.total_steps() < MAX_CYCLES, "runtime not ready");
            emu.step(CHUNK);
            uart.push_str(&emu.get_uart_output());
            emu.get_log();
        }
        let cycles = emu.total_steps();
        finish("caliptra", create_s, start, cycles, |n| {
            emu.step(n);
            emu.get_uart_output();
            emu.get_log();
        });
    }

    /// Caliptra + MCU, until the MCU runtime reaches its main loop.
    #[test]
    #[ignore]
    fn bench_mcu_boot() {
        let read = |name| std::fs::read(test_asset(name)).expect(name);
        let start = Instant::now();
        let mut emu = McuEmulator::new(
            &read("default-rom.bin"),
            &read("default-fw.bin"),
            &read("default-soc-manifest.bin"),
            &read("default-mcu-rom.bin"),
            &read("default-mcu-runtime.bin"),
            false,
            "",
        )
        .expect("Failed to create MCU emulator");
        let create_s = start.elapsed().as_secs_f64();
        let start = Instant::now();
        let mut uart = String::new();
        // Caliptra and the MCU share the UART, so the marker may be
        // interleaved with other output; its last word is rarely split.
        while !uart.contains("main loop.") {
            assert!(emu.total_steps() < MAX_CYCLES, "MCU runtime not reached");
            assert_eq!(emu.mcu_exit_status(), None);
            emu.step(CHUNK);
            uart.push_str(&emu.get_uart_output());
            emu.get_log();
        }
        let cycles = emu.total_steps();
        finish("mcu", create_s, start, cycles, |n| {
            emu.step(n);
            emu.get_uart_output();
            emu.get_log();
        });
    }
}

#[cfg(test)]
mod provisioning {
    use super::*;
    use crate::provisioning_tests::{run_idevid_flow, ECC384, MLDSA87};

    /// Boots the default ROM and firmware in the manufacturing lifecycle with
    /// the IDevID CSR requested, and runs until the runtime takes commands.
    fn boot_requesting_csr(subsystem_mode: bool) -> CaliptraEmulator {
        let rom = std::fs::read(test_asset("default-rom.bin")).expect("default-rom.bin");
        let fw = std::fs::read(test_asset("default-fw.bin")).expect("default-fw.bin");
        let soc_manifest =
            std::fs::read(test_asset("default-soc-manifest.bin")).expect("soc-manifest");
        // The default SoC manifest authorizes the real MCU runtime (see
        // build-wasm.sh), so the subsystem boot flow needs that image.
        let mcu_fw =
            std::fs::read(test_asset("default-mcu-runtime.bin")).expect("default-mcu-runtime.bin");
        let hashes: serde_json::Value =
            serde_json::from_str(&fw_pk_hashes(&fw).expect("firmware manifest")).unwrap();
        let mut emu = CaliptraEmulator::new(
            &rom,
            hashes["vendor_pk_hash"].as_str().unwrap(),
            hashes["owner_pk_hash"].as_str().unwrap(),
            Some(fw),
            Some(soc_manifest),
            "manufacturing",
            subsystem_mode,
            false,
            Some(mcu_fw),
            false,
            "",
            true,
        )
        .expect("Failed to create Caliptra emulator");
        while !emu
            .model
            .soc_ifc()
            .cptra_flow_status()
            .read()
            .ready_for_runtime()
        {
            assert!(
                emu.total_steps() < 200_000_000,
                "runtime not ready; UART:\n{}",
                emu.peek_uart_output()
            );
            emu.step(1_000_000);
            assert_eq!(emu.boot_error(), None);
            let errs = emu.get_error_registers();
            assert!(
                errs.contains("\"cptra_fw_error_fatal\":\"0x00000000\""),
                "fatal error: {errs}"
            );
        }
        emu
    }

    /// The IDevID provisioning flows, ECC and ML-DSA, on the core alone.
    #[test]
    fn test_idevid_provisioning() {
        let mut emu = boot_requesting_csr(false);
        run_idevid_flow(&mut emu, &ECC384, true);
        run_idevid_flow(&mut emu, &MLDSA87, true);
    }

    /// The same with the subsystem boot flow.
    #[test]
    fn test_idevid_provisioning_subsystem_boot() {
        let mut emu = boot_requesting_csr(true);
        run_idevid_flow(&mut emu, &ECC384, true);
        run_idevid_flow(&mut emu, &MLDSA87, true);
    }

    /// Without the manufacturing flag the ROM sends no CSR.
    #[test]
    fn test_no_csr_unless_requested() {
        let rom = std::fs::read(test_asset("default-rom.bin")).expect("default-rom.bin");
        let fw = std::fs::read(test_asset("default-fw.bin")).expect("default-fw.bin");
        let mut emu = CaliptraEmulator::new(
            &rom,
            "",
            "",
            Some(fw),
            None,
            "unprovisioned",
            false,
            false,
            None,
            false,
            "",
            false,
        )
        .expect("Failed to create Caliptra emulator");
        emu.step(40_000_000);
        assert!(emu.ready_for_runtime());
        assert!(emu.idevid_csr_envelope().is_none());
    }
}

#[cfg(test)]
mod hash_test {
    use super::*;

    #[test]
    fn test_vendor_pk_hash_matches_defaults() {
        let fw = std::fs::read(test_asset("default-fw.bin")).expect("fw");
        let hash = vendor_pk_hash_from_fw(&fw).expect("hash");

        // Print as hex bytes
        let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
        eprintln!("computed hash (bytes): {}", hex);

        // Read defaults.json
        let defaults: String = std::fs::read_to_string(test_asset("defaults.json")).unwrap();
        eprintln!("defaults.json: {}", defaults.trim());

        // The defaults.json vendor_pk_hash is big-endian u32 words
        // Our hash is raw SHA-384 bytes
        // Convert our bytes to big-endian u32 words for comparison
        let mut words = String::new();
        for chunk in hash.chunks(4) {
            words.push_str(&format!(
                "{:08x}",
                u32::from_be_bytes(chunk.try_into().unwrap())
            ));
        }
        eprintln!("computed hash (words): {}", words);

        assert!(defaults.contains(&words), "Hash mismatch!");
    }
}

#[cfg(test)]
mod otp_debug {
    use super::*;

    #[test]
    fn test_vendor_pk_hash_bytes() {
        let fw = std::fs::read(test_asset("default-fw.bin")).expect("fw");
        let hash = vendor_pk_hash_from_fw(&fw).expect("hash");
        let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
        eprintln!("Raw SHA-384 bytes: {}", hex);

        // Show what swap_endianness would do
        let mut swapped = hash;
        for i in (0..48).step_by(4) {
            swapped[i..i + 4].reverse();
        }
        let swapped_hex: String = swapped.iter().map(|b| format!("{:02x}", b)).collect();
        eprintln!("After swap_endianness: {}", swapped_hex);

        // Show what ROM would read back as u32 LE
        for i in (0..48).step_by(4) {
            let word = u32::from_le_bytes(swapped[i..i + 4].try_into().unwrap());
            eprint!("{:08X}", word);
        }
        eprintln!();
    }
}
#[cfg(test)]
mod otp_offset_debug {
    use super::*;

    #[test]
    fn debug_otp_contents() {
        let fw = std::fs::read(test_asset("default-fw.bin")).expect("fw");
        let hash = vendor_pk_hash_from_fw(&fw).expect("hash");
        eprintln!("Expected hash (first 16 bytes): {:02x?}", &hash[..16]);

        // Manually create OTP the same way the MCU model does

        let offset = 0x3f8usize; // VENDOR_HASHES_MANUF_PARTITION_BYTE_OFFSET

        // Create a buffer and do what OTP::new does
        let total_size = 4096; // big enough
        let mut partitions = vec![0u8; total_size];

        // swap endianness and store - this is what OTP::new does
        let mut swapped = hash;
        for i in (0..48).step_by(4) {
            swapped[i..i + 4].reverse();
        }
        partitions[offset..offset + 48].copy_from_slice(&swapped);

        // Now read back the way the ROM does: u32 LE at offset + i*4
        eprintln!("OTP contents at offset 0x{:x}:", offset);
        for i in 0..14 {
            let addr = offset + i * 4;
            if addr + 4 <= total_size {
                let word = u32::from_le_bytes(partitions[addr..addr + 4].try_into().unwrap());
                eprint!("{:08X}", word);
            }
        }
        eprintln!();

        // What if the ROM reads from offset 0 of the partition (relative)?
        // Maybe the ROM adds some extra offset we're not seeing
        eprintln!("Checking if there's an 8-byte shift...");
        for i in 0..14 {
            let addr = offset - 8 + i * 4; // Try 8 bytes earlier
            if addr + 4 <= total_size {
                let word = u32::from_le_bytes(partitions[addr..addr + 4].try_into().unwrap());
                eprint!("{:08X}", word);
            }
        }
        eprintln!();
    }
}
