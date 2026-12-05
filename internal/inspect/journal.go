package inspect

// Fields of the journal entries in captures: TELETAP_ and the OpenTelemetry attribute name, upper case
// with dots as underscores, or a teletap name where OpenTelemetry has none.
const (
	FieldEventName     = "TELETAP_EVENT_NAME"
	FieldTransport     = "TELETAP_NETWORK_TRANSPORT"
	FieldSrcAddress    = "TELETAP_SOURCE_ADDRESS"
	FieldSrcPort       = "TELETAP_SOURCE_PORT"
	FieldDstAddress    = "TELETAP_DESTINATION_ADDRESS"
	FieldDstPort       = "TELETAP_DESTINATION_PORT"
	FieldCommunityID   = "TELETAP_COMMUNITY_ID"
	FieldTCPState      = "TELETAP_TCP_STATE"
	FieldTCPOldState   = "TELETAP_TCP_OLD_STATE"
	FieldDurationMs    = "TELETAP_DURATION_MS"
	FieldDropReason    = "TELETAP_DROP_REASON"
	FieldFaultName     = "TELETAP_FAULT_NAME"
	FieldFaultSpec     = "TELETAP_FAULT_SPEC"
	FieldFaultCounters = "TELETAP_FAULT_COUNTERS"

	fieldStopReason      = "TELETAP_STOP_REASON"
	fieldPacketsReceived = "TELETAP_PACKETS_RECEIVED"
	fieldPacketsMatched  = "TELETAP_PACKETS_MATCHED"
	fieldPacketsWritten  = "TELETAP_PACKETS_WRITTEN"
	fieldKernelDrops     = "TELETAP_PACKETS_KERNEL_DROPPED"
	fieldUserDrops       = "TELETAP_PACKETS_USER_DROPPED"
	// fieldStopSummary is repeated, once per summary line.
	fieldStopSummary = "TELETAP_STOP_SUMMARY"
)

// journalFields lists every field teletap writes besides MESSAGE. The Wireshark plugin must know them all.
var journalFields = []string{
	FieldEventName, FieldTransport, FieldSrcAddress, FieldSrcPort, FieldDstAddress, FieldDstPort,
	FieldCommunityID, FieldTCPState, FieldTCPOldState, FieldDurationMs, FieldDropReason,
	FieldFaultName, FieldFaultSpec, FieldFaultCounters,
	fieldStopReason, fieldPacketsReceived, fieldPacketsMatched, fieldPacketsWritten, fieldKernelDrops, fieldUserDrops,
	fieldStopSummary,
}
