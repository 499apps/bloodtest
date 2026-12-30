/*
 * BloodTest Early Launch Anti-Malware (ELAM) Driver Scaffold.
 * Production deployment requires Microsoft Virus Initiative (MVI) signing.
 */
#include <ntddk.h>

static VOID bt_elam_unload(PDRIVER_OBJECT driver_obj) {
    UNREFERENCED_PARAMETER(driver_obj);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver_obj, PUNICODE_STRING reg_path) {
    UNREFERENCED_PARAMETER(reg_path);
    driver_obj->DriverUnload = bt_elam_unload;
    return STATUS_SUCCESS;
}
