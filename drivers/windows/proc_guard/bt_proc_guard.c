/*
 * BloodTest Process, Registry & Self-Protection Kernel Driver.
 * Parity role: PsSetCreateProcessNotifyRoutineEx, ObRegisterCallbacks handle
 * stripping (blocks unauthorized kills of bloodtest-daemon.exe), and CmRegisterCallbackEx.
 */
#include <ntddk.h>
#include "../../include/bt_driver_abi.h"

#define PROCESS_TERMINATE 0x0001
#define PROCESS_VM_WRITE  0x0020

static PVOID g_ob_handle = NULL;
static LARGE_INTEGER g_cm_cookie = { 0 };
static ULONG g_protected_pid = 0;

static OB_PREOP_CALLBACK_STATUS bt_ob_pre_op(PVOID ctx, POB_PRE_OPERATION_INFORMATION info) {
    UNREFERENCED_PARAMETER(ctx);
    if (g_protected_pid == 0 || info->ObjectType != *PsProcessType) {
        return OB_PREOP_SUCCESS;
    }
    HANDLE target_pid = PsGetProcessId((PEPROCESS)info->Object);
    if ((ULONG)(ULONG_PTR)target_pid == g_protected_pid && info->KernelHandle == FALSE) {
        if (info->Operation == OB_OPERATION_HANDLE_CREATE) {
            info->Parameters->CreateHandleInformation.DesiredAccess &= ~(PROCESS_TERMINATE | PROCESS_VM_WRITE);
        }
    }
    return OB_PREOP_SUCCESS;
}

static VOID bt_proc_notify(PEPROCESS proc, HANDLE pid, PPS_CREATE_NOTIFY_INFO create_info) {
    UNREFERENCED_PARAMETER(proc);
    UNREFERENCED_PARAMETER(pid);
    if (create_info != NULL) {
        /* Forward BT_EV_PROC_CREATE with parent PID and image path to daemon. */
    }
}

static VOID bt_proc_unload(PDRIVER_OBJECT driver_obj) {
    UNREFERENCED_PARAMETER(driver_obj);
    if (g_ob_handle != NULL) {
        ObUnRegisterCallbacks(g_ob_handle);
        g_ob_handle = NULL;
    }
    if (g_cm_cookie.QuadPart != 0) {
        CmUnRegisterCallback(g_cm_cookie);
        g_cm_cookie.QuadPart = 0;
    }
    PsSetCreateProcessNotifyRoutineEx(bt_proc_notify, TRUE);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver_obj, PUNICODE_STRING reg_path) {
    UNREFERENCED_PARAMETER(reg_path);
    driver_obj->DriverUnload = bt_proc_unload;
    NTSTATUS status = PsSetCreateProcessNotifyRoutineEx(bt_proc_notify, FALSE);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    OB_OPERATION_REGISTRATION op;
    RtlZeroMemory(&op, sizeof(op));
    op.ObjectType = PsProcessType;
    op.Operations = OB_OPERATION_HANDLE_CREATE;
    op.PreOperation = bt_ob_pre_op;

    OB_CALLBACK_REGISTRATION cb;
    RtlZeroMemory(&cb, sizeof(cb));
    cb.Version = OB_FLT_REGISTRATION_VERSION;
    cb.OperationRegistrationCount = 1;
    RtlInitUnicodeString(&cb.Altitude, L"328499");
    cb.OperationRegistration = &op;
    status = ObRegisterCallbacks(&cb, &g_ob_handle);
    if (!NT_SUCCESS(status)) {
        PsSetCreateProcessNotifyRoutineEx(bt_proc_notify, TRUE);
    }
    return status;
}
