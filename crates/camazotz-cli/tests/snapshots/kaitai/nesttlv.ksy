meta:
  id: nesttlv
  endian: be
doc: 'The top-level type parses client_to_device messages. Types of the other direction (from_device_op_0x30, from_device_op_0xa1) are types of this file; parse them by name. Conversation state machine (documentation only): 3 states, 4 transitions, initial state `s0`.'
seq:
  - id: message
    type:
      switch-on: selector
      cases:
        48: to_device_t01
instances:
  selector:
    pos: 0
    type: u1
types:
  to_device_t01:
    seq:
      - id: field_00
        doc: 'Nested blocks, up to 5 levels deep (Kaitai has no depth limit; a reader should enforce it).'
        type: tlv_items
        size-eos: true
  to_device_t02:
    doc: 'Has neither an opcode nor a type key: it is not in the switch of the top-level type. Not in the switch of the top-level type: its type field is not the one the switch reads.'
    seq:
      - id: field_00
        contents: [0x21]
      - id: field_01
        type: u2
      - id: field_02
        type: u1
        enum: to_device_t02_field_02
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x30:
    seq:
      - id: field_00
        doc: 'Nested blocks, up to 5 levels deep (Kaitai has no depth limit; a reader should enforce it).'
        type: tlv_items
        size-eos: true
  from_device_op_0xa1_record:
    doc: 'One record of the list.'
    seq:
      - id: field_00
        type: u2
      - id: field_01
        type: u4
  from_device_op_0xa1:
    seq:
      - id: field_00
        contents: [0xa1]
      - id: field_01
        type: u2
      - id: field_02
        type: u1
      - id: records
        type: from_device_op_0xa1_record
        repeat: expr
        repeat-expr: field_02
  tlv_items:
    seq:
      - id: items
        type: tlv_item
        repeat: eos
  tlv_item:
    seq:
      - id: tag
        type: u1
      - id: len_first
        type: u1
      - id: len_ext_1
        type: u1
        if: len_first == 129
      - id: len_ext_2
        type: u2be
        if: len_first == 130
      - id: len_ext_4
        type: u4be
        if: len_first == 132
      - id: len_ext_3_high
        type: u1
        if: len_first == 131
      - id: len_ext_3_low
        type: u2be
        if: len_first == 131
      - id: value
        size: len
        type:
          switch-on: tag
          cases:
            48: tlv_items
            162: tlv_items
    instances:
      len:
        value: 'len_first < 128 ? len_first : (len_first == 129 ? len_ext_1 : (len_first == 130 ? len_ext_2 : (len_first == 131 ? len_ext_3_high * 65536 + len_ext_3_low : len_ext_4)))'
enums:
  to_device_t02_field_02:
    1: v_1
    2: v_2
    3: v_3
