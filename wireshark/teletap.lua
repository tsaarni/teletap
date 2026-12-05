local p = Proto("teletap", "teletap")

local names = {
	"MESSAGE", "TYPE", "PROTO", "SRC", "DST", "COMMUNITY_ID", "STATE", "OLD_STATE", "REASON",
	"FAULT", "CHANGE", "FAULT_SPEC", "FAULT_COUNTERS",
}
local journal = { CONNECT_MS = ProtoField.double("teletap.connect_ms", "Connect time (ms)") }
for _, n in ipairs(names) do
	journal[n] = ProtoField.string("teletap." .. n:lower(), n)
end

local dnat = ProtoField.string("teletap.dnat", "DNAT to")
local snat = ProtoField.string("teletap.snat", "SNAT to")
local process = ProtoField.string("teletap.process", "Socket owner")
local pid = ProtoField.uint32("teletap.pid", "PID")
local container = ProtoField.string("teletap.container", "Container")

p.fields = { dnat, snat, process, pid, container }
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
		for pos, full, value in ("\n" .. s):gmatch("\n()([%u%d_]+)=([^\n]*)") do
			local name = full:gsub("^TELETAP_", "")
			local f = journal[name]
			if f then
				local at = tvb(pos - 1 + #full, #value)
				root():add(f, at, f == journal.CONNECT_MS and tonumber(value) or value)
			end
			if name == "MESSAGE" then
				pinfo.cols.protocol = "teletap"
				pinfo.cols.info = value
			end
		end
	end

	local function hidden(f, v)
		tree:add(f, v):set_hidden()
	end
	for _, c in ipairs({ comments() }) do
		local text = tostring(c.value)
		local d = text:match("^Service DNAT: (.+)$")
		local sn = text:match("^SNAT: peer sees source (.+)$")
		local comm, n, rest = text:match("^socket owner: (.+) pid (%d+)(.*)$")
		if d then
			hidden(dnat, d)
		elseif sn then
			hidden(snat, sn)
		elseif comm then
			hidden(process, comm)
			hidden(pid, tonumber(n))
			local ctr = rest:match("%(container (.+)%)")
			if ctr then
				hidden(container, ctr)
			end
		end
	end
end

register_postdissector(p)
