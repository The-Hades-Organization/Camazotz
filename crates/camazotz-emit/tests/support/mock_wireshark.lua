-- Wireshark API mínima para rodar um dissector gerado fora do Wireshark.
-- Uso: lua mock_wireshark.lua <dissector.lua> <porta-origem> <porta-destino> <segmento-hex>...
-- Cada segmento chega ao dissector como um segmento TCP; a remontagem (`desegment_len`) é emulada. Imprime uma linha por
-- item da árvore (`ADD <recuo><campo>=<valor>`), o texto da coluna Info e os bytes que ficaram pendentes.

local script, src_port, dst_port = arg[1], tonumber(arg[2]), tonumber(arg[3])
local LOG = {}

base = { DEC = "dec", HEX = "hex" }
DESEGMENT_ONE_MORE_SEGMENT = 0x0fffffff

local function make_field(kind)
    return function(abbr, name, _)
        return { kind = kind, abbr = abbr, name = name }
    end
end
ProtoField = { string = make_field("string"), bytes = make_field("bytes") }
for _, width in ipairs({ 8, 16, 24, 32, 64 }) do
    ProtoField["uint" .. width] = make_field("uint")
end

local registered = { fields = nil }
function Proto(filter, name)
    local p = { is_proto = true, filter = filter, name = name }
    function p:register_heuristic(transport, fn) registered.heuristic = { transport = transport, fn = fn } end
    registered.proto = p
    return p
end

registered.ports = {}
DissectorTable = {
    get = function(name)
        return { add = function(_, port, p) registered.ports[#registered.ports + 1] = name .. ":" .. port end }
    end,
}
Dissector = { get = function() return nil end }

local new_tvb

local function new_range(str)
    local range = { str = str }
    function range:tvb() return new_tvb(str) end
    return range
end

new_tvb = function(str)
    local tvb = {}
    function tvb:raw() return str end
    function tvb:len() return #str end
    setmetatable(tvb, {
        __call = function(_, offset, length)
            offset = offset or 0
            length = length or (#str - offset)
            assert(offset >= 0 and length >= 0 and offset + length <= #str, "range outside the buffer")
            return new_range(str:sub(offset + 1, offset + length))
        end,
    })
    return tvb
end

local function value_of(field, str, little)
    if field.kind == "string" then
        return str
    elseif field.kind == "uint" then
        local value = 0
        for i = 1, #str do
            local byte = little and str:byte(#str - i + 1) or str:byte(i)
            value = value * 256 + byte
        end
        return tostring(value)
    end
    return (str:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function make_tree(depth)
    local tree = {}
    local function add(little)
        return function(_, a, b, c)
            local item = { set_generated = function() end }
            if a.is_proto then
                LOG[#LOG + 1] = string.rep("  ", depth) .. "ADD message " .. (c or "")
                item.add = make_tree(depth + 1).add
                item.add_le = make_tree(depth + 1).add_le
                return setmetatable(item, { __index = function(t, k) return rawget(t, k) end })
            end
            local value = c or value_of(a, b.str, little)
            LOG[#LOG + 1] = string.rep("  ", depth) .. "ADD " .. a.name .. "=" .. value
            return item
        end
    end
    tree.add = add(false)
    tree.add_le = add(true)
    return tree
end

dofile(script)
assert(registered.proto.dissector, "the dissector did not define proto.dissector")

local pending = ""
for index = 4, #arg do
    local hex = arg[index]
    local segment = hex:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end)
    local buffer = pending .. segment
    local pinfo = {
        src_port = src_port,
        dst_port = dst_port,
        desegment_len = 0,
        desegment_offset = 0,
        cols = {
            protocol = { set = function() end },
            info = { set = function(_, text) LOG[#LOG + 1] = "INFO " .. text end },
        },
    }
    local tree = make_tree(0)
    registered.proto.dissector(new_tvb(buffer), pinfo, tree)
    if pinfo.desegment_len ~= 0 then
        pending = buffer:sub(pinfo.desegment_offset + 1)
    else
        pending = ""
    end
end
for _, line in ipairs(LOG) do print(line) end
print("PENDING " .. #pending)
for _, port in ipairs(registered.ports) do print("PORT " .. port) end
