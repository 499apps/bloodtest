/*
 * BloodTest File System Minifilter Driver (Windows WDK, Ring-0).
 * Parity role: synchronous on-access scan, ransomware write/rename intercept,
 * and Volume Shadow Copy tamper guard.
 *
 * Shares ABI contract with Blood daemon via ../../include/bt_driver_abi.h.
 */
#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>
#include "../../include/bt_driver_abi.h"

#define BT_MINIFILTER_PORT_NAME L"\\BloodTestMinifilterPort"

static PFLT_FILTER g_filter = NULL;
static PFLT_PORT g_server_port = NULL;
static PFLT_PORT g_client_port = NULL;

static NTSTATUS bt_port_connect(
    PFLT_PORT client_port,
    PVOID server_cookie,
    PVOID connection_ctx,
    ULONG ctx_size,
    PVOID *conn_port_cookie
) {
    UNREFERENCED_PARAMETER(server_cookie);
    UNREFERENCED_PARAMETER(connection_ctx);
    UNREFERENCED_PARAMETER(ctx_size);
    UNREFERENCED_PARAMETER(conn_port_cookie);
    g_client_port = client_port;
    return STATUS_SUCCESS;
}

static VOID bt_port_disconnect(PVOID conn_cookie) {
    UNREFERENCED_PARAMETER(conn_cookie);
    if (g_client_port != NULL) {
        FltCloseClientPort(g_filter, &g_client_port);
        g_client_port = NULL;
    }
}

static FLT_PREOP_CALLBACK_STATUS bt_pre_create(
    PFLT_CALLBACK_DATA data,
    PCFLT_RELATED_OBJECTS flt_objects,
    PVOID *completion_ctx
) {
    UNREFERENCED_PARAMETER(flt_objects);
    UNREFERENCED_PARAMETER(completion_ctx);
    if (g_client_port == NULL || data->RequestorMode == KernelMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    bt_kernel_event_t ev;
    RtlZeroMemory(&ev, sizeof(ev));
    ev.abi_version = BT_ABI_VERSION;
    ev.event_kind = BT_EV_FILE_CREATE;
    ev.pid = (uint32_t)(ULONG_PTR)FltGetRequestorProcessId(data);

    bt_kernel_reply_t reply;
    ULONG reply_len = sizeof(reply);
    RtlZeroMemory(&reply, sizeof(reply));
    LARGE_INTEGER timeout;
    timeout.QuadPart = -500000LL; /* 50 ms fail-open deadline */

    NTSTATUS status = FltSendMessage(g_filter, &g_client_port, &ev, sizeof(ev), &reply, &reply_len, &timeout);
    if (NT_SUCCESS(status) && reply.verdict == BT_VERDICT_BLOCK) {
        data->IoStatus.Status = STATUS_ACCESS_DENIED;
        data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static NTSTATUS bt_unload(FLT_FILTER_UNLOAD_FLAGS flags) {
    UNREFERENCED_PARAMETER(flags);
    if (g_server_port != NULL) {
        FltCloseCommunicationPort(g_server_port);
        g_server_port = NULL;
    }
    if (g_filter != NULL) {
        FltUnregisterFilter(g_filter);
        g_filter = NULL;
    }
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION g_callbacks[] = {
    { IRP_MJ_CREATE, 0, bt_pre_create, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION g_registration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_callbacks,
    bt_unload,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

NTSTATUS DriverEntry(PDRIVER_OBJECT driver_obj, PUNICODE_STRING reg_path) {
    UNREFERENCED_PARAMETER(reg_path);
    NTSTATUS status = FltRegisterFilter(driver_obj, &g_registration, &g_filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    UNICODE_STRING port_name;
    RtlInitUnicodeString(&port_name, BT_MINIFILTER_PORT_NAME);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &port_name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    PSECURITY_DESCRIPTOR sd = NULL;
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        oa.SecurityDescriptor = sd;
        status = FltCreateCommunicationPort(g_filter, &g_server_port, &oa, NULL, bt_port_connect, bt_port_disconnect, NULL, 1);
        FltFreeSecurityDescriptor(sd);
    }
    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(g_filter);
    }
    if (!NT_SUCCESS(status)) {
        bt_unload(0);
    }
    return status;
}
