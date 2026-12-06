package inspect

// Fields of the capture journal entries, for any event source: TELETAP_ and the OpenTelemetry attribute
// name, upper case with dots as underscores, or a teletap name where OpenTelemetry has none.
const (
	// FieldEventName is <area>.<action>, such as tcp.connect, fault.installed or capture.stop.
	FieldEventName   = "TELETAP_EVENT_NAME"
	FieldTransport   = "TELETAP_NETWORK_TRANSPORT"
	FieldSrcAddress  = "TELETAP_SOURCE_ADDRESS"
	FieldSrcPort     = "TELETAP_SOURCE_PORT"
	FieldDstAddress  = "TELETAP_DESTINATION_ADDRESS"
	FieldDstPort     = "TELETAP_DESTINATION_PORT"
	FieldCommunityID = "TELETAP_COMMUNITY_ID"
	FieldTCPState    = "TELETAP_TCP_STATE"
	FieldTCPOldState = "TELETAP_TCP_OLD_STATE"
	// FieldDurationMs is for any timed event, not only connects.
	FieldDurationMs = "TELETAP_DURATION_MS"
	FieldDropReason = "TELETAP_DROP_REASON"
	FieldContainer  = "TELETAP_CONTAINER"
	FieldPID        = "TELETAP_PID"
	FieldTID        = "TELETAP_TID"
	FieldParentPID  = "TELETAP_PARENT_PID"
	FieldCommand    = "TELETAP_COMMAND"
	FieldExecutable = "TELETAP_EXECUTABLE"
	// FieldArgs is repeated, once per argument.
	FieldArgs     = "TELETAP_ARGS"
	FieldExitCode = "TELETAP_EXIT_CODE"
	FieldSignal   = "TELETAP_SIGNAL"
	FieldSyscall  = "TELETAP_SYSCALL"
	// FieldPath is the file of a syscall, in the container's filesystem.
	FieldPath = "TELETAP_PATH"
	// FieldReason is the reason of a container status in Kubernetes, such as OOMKilled.
	FieldReason         = "TELETAP_REASON"
	FieldRecordingName  = "TELETAP_RECORDING_NAME"
	FieldThresholdName  = "TELETAP_THRESHOLD_NAME"
	FieldMetric         = "TELETAP_METRIC"
	FieldMetricValue    = "TELETAP_METRIC_VALUE"
	FieldThresholdValue = "TELETAP_THRESHOLD_VALUE"
	FieldFaultName      = "TELETAP_FAULT_NAME"
	FieldFaultSpec      = "TELETAP_FAULT_SPEC"
	FieldFaultCounters  = "TELETAP_FAULT_COUNTERS"

	fieldStopReason      = "TELETAP_STOP_REASON"
	fieldPacketsReceived = "TELETAP_PACKETS_RECEIVED"
	fieldPacketsMatched  = "TELETAP_PACKETS_MATCHED"
	fieldPacketsWritten  = "TELETAP_PACKETS_WRITTEN"
	fieldKernelDrops     = "TELETAP_PACKETS_KERNEL_DROPPED"
	fieldUserDrops       = "TELETAP_PACKETS_USER_DROPPED"
	// fieldStopSummary is repeated, once per summary line.
	fieldStopSummary = "TELETAP_STOP_SUMMARY"
)

// journalFields lists every field teletap writes besides MESSAGE. A test checks that skill/wireshark/teletap.lua
// knows them all. The plugin reads single-line values only.
var journalFields = []string{
	FieldEventName, FieldTransport, FieldSrcAddress, FieldSrcPort, FieldDstAddress, FieldDstPort,
	FieldCommunityID, FieldTCPState, FieldTCPOldState, FieldDurationMs, FieldDropReason,
	FieldContainer, FieldPID, FieldParentPID, FieldCommand, FieldExecutable, FieldArgs, FieldExitCode, FieldSignal,
	FieldReason,
	FieldRecordingName, FieldThresholdName, FieldMetric, FieldMetricValue, FieldThresholdValue,
	FieldFaultName, FieldFaultSpec, FieldFaultCounters,
	fieldStopReason, fieldPacketsReceived, fieldPacketsMatched, fieldPacketsWritten, fieldKernelDrops, fieldUserDrops,
	fieldStopSummary,
}
