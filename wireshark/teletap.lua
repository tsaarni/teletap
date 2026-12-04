-- teletap.lua: filterable fields for teletap pcapng captures (Wireshark 4.0+).
--
-- Adds the TCP events and injected-fault changes (journal entries) and the
-- per-flow comments as fields under "teletap", e.g.:
--
--   teletap.type == "retransmit"         teletap.fault == "slow"
--   teletap.reason == "NETFILTER_DROP"   teletap.connect_ms > 100
--   teletap.process == "nslookup"        teletap.dnat contains "coredns"
--   teletap.message                      (all events)
--
-- All fields: skill/SKILL.md (Wireshark plugin).
--
-- Install: copy to the personal Lua plugins folder (Help > About Wireshark >
-- Folders), e.g. ~/.local/lib/wireshark/plugins, or for one run:
-- tshark -X lua_script:teletap.lua ...

local p = Proto("teletap", "teletap")

-- Journal entry fields: MESSAGE and TELETAP_<NAME> as teletap.<name>.
local names = { "MESSAGE", "TYPE", "PROTO", "SRC", "DST", "STATE", "OLD_STATE", "REASON", "FAULT", "CHANGE" }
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

	-- A journal entry: NAME=value lines, the timestamp first.
	local s = tvb:raw()
	if s:sub(1, 21) == "__REALTIME_TIMESTAMP=" then
		for pos, full, value in s:gmatch("()([%u_]+)=([^\n]*)") do
			local name = full:gsub("^TELETAP_", "")
			local f = journal[name]
			if f then
				local at = tvb(pos + #full, #value) -- pos is 1-based, past "="
				root():add(f, at, f == journal.CONNECT_MS and tonumber(value) or value)
			end
			if name == "MESSAGE" then
				pinfo.cols.protocol = "teletap"
				pinfo.cols.info = value
			end
		end
	end

	-- Flow comments: "Service DNAT: svc:port -> pod ip:port", "SNAT: peer
	-- sees source ip:port", "socket owner: comm pid N (container c)". Their
	-- fields are hidden: filterable, but Wireshark shows the comments already.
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
