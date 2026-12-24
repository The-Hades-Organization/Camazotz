-- ---------------------------------------------------------------------------------------------------------------------
-- Runtime: framing, type matching and the message tree. Identical in every generated dissector.
-- ---------------------------------------------------------------------------------------------------------------------

local MAX_MESSAGE = 1048576
local MAX_SEPARATOR_SCAN = 64
local MAX_TOKEN_SCAN = 512
local TYPE_KEY_REACH = 128
local NEED_MORE = {}
local INVALID = {}

local function band(value, mask)
    local result, bit = 0, 1
    while value > 0 and mask > 0 do
        if value % 2 == 1 and mask % 2 == 1 then
            result = result + bit
        end
        value = math.floor(value / 2)
        mask = math.floor(mask / 2)
        bit = bit * 2
    end
    return result
end

local function read_uint(raw, offset, width, little)
    local value = 0
    for i = 0, width - 1 do
        local index = little and (offset + width - i) or (offset + i + 1)
        value = value * 256 + raw:byte(index)
    end
    return value
end

local function is_digit(byte)
    return byte ~= nil and byte >= 48 and byte <= 57
end

-- Start of the ASCII decimal length field, or NEED_MORE / INVALID.
local function ascii_start(raw, anchor, digits)
    if anchor.kind == "fixed" then
        return anchor.offset
    end
    if anchor.kind == "after_separator" then
        local seen = 0
        for position = 1, #raw do
            if raw:byte(position) == anchor.byte then
                seen = seen + 1
                if seen == anchor.count then
                    return position
                end
            end
        end
        if #raw >= MAX_SEPARATOR_SCAN then
            return INVALID
        end
        return NEED_MORE
    end
    for position = 2, #raw do
        if raw:byte(position - 1) == anchor.byte and is_digit(raw:byte(position)) then
            if position + digits > #raw then
                return NEED_MORE
            end
            local all_digits = true
            for i = 0, digits - 1 do
                all_digits = all_digits and is_digit(raw:byte(position + i))
            end
            if all_digits and not is_digit(raw:byte(position + digits)) then
                return position - 1
            end
        end
    end
    if #raw >= MAX_TOKEN_SCAN then
        return INVALID
    end
    return NEED_MORE
end

-- Length of the message starting at the first byte of `raw`: a number, NEED_MORE or INVALID.
local function frame_length(raw, rule)
    local kind = rule.kind
    if kind == "datagram" or kind == "unframed" then
        return #raw
    elseif kind == "fixed_size" then
        return rule.size
    elseif kind == "length_prefix" then
        local value, header
        if rule.varint then
            value, header = 0, 0
            local scale = 1
            while true do
                local byte = raw:byte(rule.offset + header + 1)
                if byte == nil then
                    return NEED_MORE
                end
                value = value + (byte % 128) * scale
                scale = scale * 128
                header = header + 1
                if byte < 128 then
                    break
                end
                if header >= 5 then
                    return INVALID
                end
            end
        else
            header = rule.width
            if #raw < rule.offset + header then
                return NEED_MORE
            end
            value = read_uint(raw, rule.offset, header, rule.little)
        end
        local total = rule.whole and value or (rule.offset + header + value)
        if total <= 0 or total > MAX_MESSAGE then
            return INVALID
        end
        return total
    elseif kind == "ascii_length" then
        local start = ascii_start(raw, rule.anchor, rule.digits)
        if start == NEED_MORE or start == INVALID then
            return start
        end
        if #raw < start + rule.digits then
            return NEED_MORE
        end
        local value = 0
        for i = 1, rule.digits do
            local byte = raw:byte(start + i)
            if not is_digit(byte) then
                return INVALID
            end
            value = value * 10 + (byte - 48)
        end
        local total = start + rule.digits + value + rule.trailer
        if total > MAX_MESSAGE then
            return INVALID
        end
        return total
    elseif kind == "delimiter" then
        local first, last = raw:find(rule.bytes, 1, true)
        if first == nil then
            return NEED_MORE
        end
        return last
    end
    return INVALID
end

-- Token `index` (zero-based) of the header, split on `separator`; nil when absent or cut by the header window.
local function type_key_matches(raw, key)
    local truncated = #raw > TYPE_KEY_REACH
    local header = raw:sub(1, TYPE_KEY_REACH)
    local separator = string.char(key.separator)
    local position, index = 1, 0
    while true do
        local stop = header:find(separator, position, true)
        if index == key.index then
            if stop == nil and truncated then
                return false
            end
            return header:sub(position, (stop or #header + 1) - 1) == key.value
        end
        if stop == nil then
            return false
        end
        position = stop + 1
        index = index + 1
    end
end

local function type_matches(ty, raw, from_device)
    if from_device ~= nil and ty.from_device ~= from_device then
        return false
    end
    local match = ty.match
    if match == nil then
        return false
    end
    if match.kind == "opcode" then
        if #raw < match.offset + match.width then
            return false
        end
        local value = read_uint(raw, match.offset, match.width, match.little)
        if match.mask ~= nil then
            value = band(value, match.mask)
        end
        return value == match.value
    end
    return type_key_matches(raw, match)
end

local function find_type(raw, from_device)
    for _, ty in ipairs(TYPES) do
        if type_matches(ty, raw, from_device) then
            return ty
        end
    end
    return nil
end

-- Offsets and widths of the fields of this message; variable-width fields end at their delimiter byte.
local function layout(ty, raw)
    local fields = ty.fields
    if not ty.variable then
        for _, field in ipairs(fields) do
            if field.offset + field.width > #raw then
                return nil
            end
        end
        return fields
    end
    local out = {}
    local cursor = fields[1] and fields[1].offset or 0
    local previous_end = cursor
    for i, field in ipairs(fields) do
        cursor = cursor + math.max(0, field.offset - previous_end)
        previous_end = field.offset + field.width
        if cursor > #raw then
            return nil
        end
        local width = field.width
        if field.delimiter ~= nil then
            local found = raw:find(string.char(field.delimiter), cursor + 1, true)
            width = found and (found - 1 - cursor) or (#raw - cursor)
        end
        if (width == 0 and field.delimiter == nil) or cursor + width > #raw then
            return nil
        end
        out[i] = { pf = field.pf, kind = field.kind, little = field.little, offset = cursor, width = width }
        cursor = cursor + width
    end
    return out
end

local function add_field(tree, field, tvb, pinfo)
    local range = tvb(field.offset, field.width)
    if field.kind == "uint" and field.little then
        tree:add_le(field.pf, range)
    else
        tree:add(field.pf, range)
    end
    if field.kind == "json" then
        local json = Dissector.get("json")
        if json ~= nil and field.width > 0 then
            -- The body is shown as text above; the JSON dissector adds its own tree when it is available.
            pcall(function() json:call(range:tvb(), pinfo, tree) end)
        end
    end
end

local function dissect_message(tvb, pinfo, tree, from_device)
    local raw = tvb:raw()
    local ty = find_type(raw, from_device)
    local subtree = tree:add(proto, tvb(), NAME)
    if ty == nil then
        subtree:add(pf_type, tvb(0, 0), "unknown"):set_generated()
        subtree:add(pf_data, tvb())
        return "unknown"
    end
    subtree:add(pf_type, tvb(0, 0), ty.id):set_generated()
    subtree:add(pf_direction, tvb(0, 0), ty.from_device and "device to client" or "client to device"):set_generated()
    local fields = layout(ty, raw)
    if fields == nil then
        subtree:add(pf_data, tvb())
        return ty.id
    end
    for _, field in ipairs(fields) do
        add_field(subtree, field, tvb, pinfo)
    end
    return ty.id
end

local function direction_of(pinfo)
    if next(PORT_SET) == nil then
        return nil
    end
    if DEVICE_ROLE == "server" then
        return PORT_SET[pinfo.src_port] ~= nil
    end
    return PORT_SET[pinfo.dst_port] ~= nil
end

local function framing_of(from_device)
    if from_device == nil then
        return FRAMING_TO_DEVICE or FRAMING_FROM_DEVICE
    end
    return from_device and FRAMING_FROM_DEVICE or FRAMING_TO_DEVICE
end

local function dissect_stream(tvb, pinfo, tree, reassemble)
    local from_device = direction_of(pinfo)
    local rule = framing_of(from_device)
    pinfo.cols.protocol:set(NAME)
    local raw = tvb:raw()
    local offset = 0
    local labels = {}
    while offset < tvb:len() do
        local rest = raw:sub(offset + 1)
        local length = #rest
        if rule ~= nil then
            length = frame_length(rest, rule)
            if length == NEED_MORE then
                if reassemble then
                    pinfo.desegment_offset = offset
                    pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT
                    return tvb:len()
                end
                length = #rest
            elseif length == INVALID or length == 0 then
                length = #rest
            end
        end
        if length > #rest then
            if reassemble then
                pinfo.desegment_offset = offset
                pinfo.desegment_len = length - #rest
                return tvb:len()
            end
            length = #rest
        end
        labels[#labels + 1] = dissect_message(tvb(offset, length):tvb(), pinfo, tree, from_device)
        offset = offset + length
    end
    pinfo.cols.info:set(table.concat(labels, ", "))
    return tvb:len()
end

function proto.dissector(tvb, pinfo, tree)
    return dissect_stream(tvb, pinfo, tree, TRANSPORT == "tcp")
end

-- Heuristic: accept the first message only when it is complete and has a known type.
local function heuristic(tvb, pinfo, tree)
    local raw = tvb:raw()
    local from_device = direction_of(pinfo)
    local rule = framing_of(from_device)
    if rule ~= nil then
        local length = frame_length(raw, rule)
        if length == NEED_MORE or length == INVALID or length == 0 or length > #raw then
            return false
        end
        raw = raw:sub(1, length)
    end
    if find_type(raw, from_device) == nil then
        return false
    end
    pinfo.conversation = proto
    dissect_stream(tvb, pinfo, tree, TRANSPORT == "tcp")
    return true
end
