// Licensed under the Apache-2.0 license

//! What the emulators do between cycles: the SoC's part of the core
//! emulator's boot, and stopping at a firmware status.

use caliptra_api::SocManager;
use caliptra_hw_model::{HwModel, ModelEmulated};

#[cfg(feature = "caliptra-1x")]
use crate::emu_1x::start_upload;
#[cfg(not(feature = "caliptra-1x"))]
use crate::emu_2x::start_upload;

/// The CPTRA_DBG_MANUF_SERVICE_REG flag that asks the ROM for the IDevID
/// certificate signing request. On hardware a manufacturing tester sets it
/// (over JTAG, or from the SoC) before releasing Caliptra from reset.
pub(crate) const MFG_FLAG_GENERATE_IDEVID_CSR: u32 = 0x01;

/// The images to load. 1.x takes only the firmware bundle.
#[cfg_attr(feature = "caliptra-1x", allow(dead_code))]
pub(crate) struct Firmware {
    pub fw: Vec<u8>,
    pub soc_manifest: Option<Vec<u8>>,
    pub mcu_fw: Option<Vec<u8>>,
}

enum Stage {
    /// Waiting for the ROM to hand over the IDevID CSR. Holds the firmware to
    /// load after that.
    Csr(Option<Firmware>),
    /// Waiting for the ROM to be ready for the firmware.
    Ready(Firmware),
    /// The ROM is taking the firmware.
    Loading,
    /// Nothing to do.
    Idle,
}

/// The SoC's part of the core emulator's boot: it takes the IDevID CSR and
/// loads the firmware. `advance` runs before each cycle, so the boot can be
/// stopped at any point.
pub(crate) struct Boot {
    stage: Stage,
    has_firmware: bool,
    pub idevid_csr: Option<Vec<u8>>,
    pub error: Option<String>,
}

impl Boot {
    /// `request_csr` says that the model was started with
    /// `MFG_FLAG_GENERATE_IDEVID_CSR`.
    pub fn new(request_csr: bool, firmware: Option<Firmware>) -> Self {
        Boot {
            has_firmware: firmware.is_some(),
            stage: match (request_csr, firmware) {
                (true, firmware) => Stage::Csr(firmware),
                (false, Some(firmware)) => Stage::Ready(firmware),
                (false, None) => Stage::Idle,
            },
            idevid_csr: None,
            error: None,
        }
    }

    /// Loads `firmware` once the ROM is ready for it. Fails if there already
    /// is firmware to load.
    pub fn load(&mut self, firmware: Firmware) -> Result<(), String> {
        if self.has_firmware {
            return Err("the firmware has already been loaded".into());
        }
        self.has_firmware = true;
        match &mut self.stage {
            Stage::Csr(after) => *after = Some(firmware),
            stage => *stage = Stage::Ready(firmware),
        }
        Ok(())
    }

    /// Does what is due before the next cycle. A failure ends the boot and is
    /// left in `error`.
    pub fn advance(&mut self, model: &mut ModelEmulated) {
        if matches!(self.stage, Stage::Idle) {
            return;
        }
        if let Err(e) = self.try_advance(model) {
            self.error = Some(format!("[WASM] Boot error: {e}\n"));
            self.stage = Stage::Idle;
        }
    }

    fn try_advance(&mut self, model: &mut ModelEmulated) -> Result<(), String> {
        // While the ROM takes the firmware, an error ends the mailbox command.
        if !matches!(self.stage, Stage::Loading) {
            let fatal = model.soc_ifc().cptra_fw_error_fatal().read();
            if fatal != 0 {
                return Err(format!(
                    "fatal error 0x{fatal:08x} before the ROM was ready for firmware"
                ));
            }
        }
        match &mut self.stage {
            Stage::Csr(firmware) => {
                let sent = model
                    .soc_ifc()
                    .cptra_flow_status()
                    .read()
                    .idevid_csr_ready()
                    && model
                        .soc_mbox()
                        .status()
                        .read()
                        .mbox_fsm_ps()
                        .mbox_execute_soc();
                if sent {
                    self.idevid_csr = Some(take_idevid_csr(model)?);
                    self.stage = firmware.take().map_or(Stage::Idle, Stage::Ready);
                }
            }
            Stage::Ready(firmware) => {
                // A ROM command may still be using the mailbox.
                let idle = model.soc_mbox().status().read().mbox_fsm_ps().mbox_idle();
                if model.ready_for_fw() && idle {
                    start_upload(model, firmware).map_err(|e| e.to_string())?;
                    self.stage = Stage::Loading;
                }
            }
            Stage::Loading => {
                if !model.soc_mbox().status().read().status().cmd_busy() {
                    model.finish_mailbox_execute().map_err(|e| e.to_string())?;
                    self.stage = Stage::Idle;
                }
            }
            Stage::Idle => {}
        }
        Ok(())
    }
}

/// Plays the manufacturing tester's part of the IDevID CSR flow. With
/// GENERATE_IDEVID_CSR set, the ROM builds the CSR (1.x: the ECC CSR; 2.x: an
/// envelope with the ECC and ML-DSA CSRs and their HMAC), puts it in the
/// mailbox, raises `idevid_csr_ready` and waits for the flag to clear. This
/// reads the CSR from the mailbox, clears the flag, and returns what the ROM
/// sent.
fn take_idevid_csr(model: &mut ModelEmulated) -> Result<Vec<u8>, String> {
    let mut txn = model
        .try_mailbox_receive()
        .map_err(|e| format!("reading the IDevID CSR from the mailbox: {e}"))?
        .ok_or("the IDevID CSR was not in the mailbox")?;
    let csr = std::mem::take(&mut txn.req.data);
    txn.respond_success();
    model.soc_ifc().cptra_dbg_manuf_service_reg().write(|_| 0);
    Ok(csr)
}

/// Stops an emulator's `step` when the firmware reaches a status.
pub(crate) struct StatusPause<T> {
    at: Option<T>,
    /// Whether the firmware was at the status after the last cycle. Stepping
    /// on from it must not stop again.
    reached: bool,
    /// Whether the last `step` stopped at the status, and no other was set since.
    pub paused: bool,
}

impl<T: Copy> StatusPause<T> {
    pub fn new() -> Self {
        StatusPause {
            at: None,
            reached: false,
            paused: false,
        }
    }

    /// Sets the status to stop at. `is_at` tells whether the firmware is at a
    /// status; if it already is, it has to reach the status again.
    pub fn set(&mut self, at: Option<T>, is_at: impl FnOnce(T) -> bool) {
        self.at = at;
        self.reached = at.is_some_and(is_at);
        self.paused = false;
    }

    /// Call after each cycle. Returns whether to stop.
    pub fn check(&mut self, is_at: impl FnOnce(T) -> bool) -> bool {
        let Some(at) = self.at else {
            return false;
        };
        let was_reached = std::mem::replace(&mut self.reached, is_at(at));
        self.paused = self.reached && !was_reached;
        self.paused
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::CaliptraEmulator;

    /// Boots `emu` to the runtime, stopping once in each of the ROM's self
    /// tests, its firmware verification, the FMC and the runtime.
    pub fn check_pause_at_status(emu: &mut CaliptraEmulator) {
        const KAT_COMPLETE: u32 = 387;
        const FW_PROCESSOR_IMAGE_VERIFICATION_COMPLETE: u32 = 131;
        const RT_ALIAS_DERIVATION_COMPLETE: u32 = 0x406;
        const RT_READY_FOR_COMMANDS: u32 = 0x600;
        for status in [
            KAT_COMPLETE,
            FW_PROCESSOR_IMAGE_VERIFICATION_COMPLETE,
            RT_ALIAS_DERIVATION_COMPLETE,
            RT_READY_FOR_COMMANDS,
        ] {
            emu.set_pause_status(Some(status));
            while !emu.paused_at_status() {
                assert!(emu.total_steps() < 100_000_000, "{status} not reached");
                emu.step(1_000_000);
                assert_eq!(emu.boot_error(), None);
            }
            let stopped_at = emu.total_steps();
            emu.step(10);
            assert!(!emu.paused_at_status(), "stopped again at {status}");
            assert_eq!(emu.total_steps(), stopped_at + 10);
        }
    }
}
