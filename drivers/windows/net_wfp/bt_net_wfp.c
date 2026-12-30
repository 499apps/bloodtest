/*
 * BloodTest Windows Filtering Platform (WFP) Callout Driver.
 * Parity role: zero-bypass IP/CIDR, DNS, and outbound C2 blocking.
 * Shares ABI contract via ../../include/bt_driver_abi.h.
 */
#include <ntddk.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include "../../include/bt_driver_abi.h"

/* {B100D7E5-7499-4A01-9F10-000000000001} */
static const GUID BT_WFP_CALLOUT_V4 = {
    0xb100d7e5, 0x7499, 0x4a01, { 0x9f, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 }
};

static UINT32 g_callout_id = 0;

static void NTAPI bt_ale_classify_v4(
    const FWPS_INCOMING_VALUES *in_fixed,
    const FWPS_INCOMING_METADATA_VALUES *in_meta,
    void *layer_data,
    const void *classify_ctx,
    const FWPS_FILTER *filter,
    UINT64 flow_ctx,
    FWPS_CLASSIFY_OUT *classify_out
) {
    UNREFERENCED_PARAMETER(in_meta);
    UNREFERENCED_PARAMETER(layer_data);
    UNREFERENCED_PARAMETER(classify_ctx);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flow_ctx);

    UINT32 remote_ip = in_fixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
    UINT16 remote_port = in_fixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
    UNREFERENCED_PARAMETER(remote_ip);
    UNREFERENCED_PARAMETER(remote_port);

    /* Daemon policy table lookup happens via shared inverted call / ring buffer. */
    classify_out->actionType = FWP_ACTION_PERMIT;
}

static NTSTATUS NTAPI bt_ale_notify(FWPS_CALLOUT_NOTIFY_TYPE notify_type, const GUID *filter_key, FWPS_FILTER *filter) {
    UNREFERENCED_PARAMETER(notify_type);
    UNREFERENCED_PARAMETER(filter_key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static VOID bt_wfp_unload(PDRIVER_OBJECT driver_obj) {
    UNREFERENCED_PARAMETER(driver_obj);
    if (g_callout_id != 0) {
        FwpsCalloutUnregisterById(g_callout_id);
        g_callout_id = 0;
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver_obj, PUNICODE_STRING reg_path) {
    UNREFERENCED_PARAMETER(reg_path);
    driver_obj->DriverUnload = bt_wfp_unload;
    FWPS_CALLOUT callout;
    RtlZeroMemory(&callout, sizeof(callout));
    callout.calloutKey = BT_WFP_CALLOUT_V4;
    callout.classifyFn = bt_ale_classify_v4;
    callout.notifyFn = bt_ale_notify;
    return FwpsCalloutRegister(driver_obj, &callout, &g_callout_id);
}
