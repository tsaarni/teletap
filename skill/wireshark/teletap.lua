local p = Proto("teletap", "teletap")

local names = {
	"MESSAGE", "EVENT_NAME", "NETWORK_TRANSPORT", "SOURCE_ADDRESS", "DESTINATION_ADDRESS", "COMMUNITY_ID",
	"TCP_STATE", "TCP_OLD_STATE", "DROP_REASON", "REASON", "RECORDING_NAME", "THRESHOLD_NAME", "METRIC",
	"FAULT_NAME", "FAULT_SPEC", "FAULT_COUNTERS", "STOP_REASON", "STOP_SUMMARY", "EXECUTABLE", "ARGS", "SIGNAL",
	"SYSCALL", "PATH",
}
local counts = {
	"PACKETS_RECEIVED", "PACKETS_MATCHED", "PACKETS_WRITTEN", "PACKETS_KERNEL_DROPPED", "PACKETS_USER_DROPPED",
}

-- Shared by the packet comments and the journal fields: a field name can be registered once.
local command = ProtoField.string("teletap.command", "Command")
local pid = ProtoField.uint32("teletap.pid", "PID")
local container = ProtoField.string("teletap.container", "Container")

local journal = {
	SOURCE_PORT = ProtoField.uint16("teletap.source_port", "SOURCE_PORT"),
	DESTINATION_PORT = ProtoField.uint16("teletap.destination_port", "DESTINATION_PORT"),
	DURATION_MS = ProtoField.double("teletap.duration_ms", "DURATION_MS"),
	EXIT_CODE = ProtoField.int32("teletap.exit_code", "EXIT_CODE"),
	PARENT_PID = ProtoField.uint32("teletap.parent_pid", "PARENT_PID"),
	TID = ProtoField.uint32("teletap.tid", "TID"),
	METRIC_VALUE = ProtoField.double("teletap.metric_value", "METRIC_VALUE"),
	THRESHOLD_VALUE = ProtoField.double("teletap.threshold_value", "THRESHOLD_VALUE"),
	["CONTAINER"] = container,
	["PID"] = pid,
	["COMMAND"] = command,
}
local numeric = {
	SOURCE_PORT = tonumber, DESTINATION_PORT = tonumber, DURATION_MS = tonumber, EXIT_CODE = tonumber,
	METRIC_VALUE = tonumber, THRESHOLD_VALUE = tonumber, PID = tonumber, PARENT_PID = tonumber, TID = tonumber,
}
for _, n in ipairs(counts) do
	journal[n] = ProtoField.uint64("teletap." .. n:lower(), n)
	numeric[n] = function(v) return UInt64.new(tonumber(v)) end
end
for _, n in ipairs(names) do
	journal[n] = ProtoField.string("teletap." .. n:lower(), n)
end

local dnat = ProtoField.string("teletap.dnat", "DNAT to")
local snat = ProtoField.string("teletap.snat", "SNAT to")

p.fields = { dnat, snat }
for _, f in pairs(journal) do
	table.insert(p.fields, f)
end

local comments = Field.new("frame.comment")

function p.dissector(tvb, pinfo, tree)
	local sub
	local function root()
		sub = sub or tree:add(p)
		return sub
	end

	local s = tvb:raw()
	if s:sub(1, 21) == "__REALTIME_TIMESTAMP=" then
		-- A field starts a line. pos is 1-based in "\n" .. s, so the value is at tvb offset pos - 1 + #full.
		-- Repeated fields add one tree item each. Multi-line values (name, newline, 64-bit length) are not parsed yet.
		for pos, full, value in ("\n" .. s):gmatch("\n()([%u%d_]+)=([^\n]*)") do
			local name = full:gsub("^TELETAP_", "")
			local f = journal[name]
			if f then
				local at = tvb(pos - 1 + #full, #value)
				root():add(f, at, numeric[name] and numeric[name](value) or value)
			end
			if name == "MESSAGE" then
				pinfo.cols.protocol = "teletap"
				pinfo.cols.info = value
			end
		end
	end

	for _, c in ipairs({ comments() }) do
		local text = tostring(c.value)
		local d = text:match("^Service DNAT: (.+)$")
		local sn = text:match("^SNAT: peer sees source (.+)$")
		local comm, n, rest = text:match("^socket owner: (.+) pid (%d+)(.*)$")
		if d then
			root():add(dnat, d)
		elseif sn then
			root():add(snat, sn)
		elseif comm then
			root():add(command, comm)
			root():add(pid, tonumber(n))
			local ctr = rest:match("%(container (.+)%)")
			if ctr then
				root():add(container, ctr)
			end
		end
	end
end

register_postdissector(p)
