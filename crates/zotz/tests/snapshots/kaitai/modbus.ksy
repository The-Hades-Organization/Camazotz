meta:
  id: modbus
doc: 'The top-level type parses client_to_device messages. Types of the other direction (from_device_op_0x04, from_device_op_0x05, from_device_op_0x01, from_device_op_0x10, from_device_op_0x0f, from_device_op_0x03, from_device_op_0x02, from_device_op_0x06, from_device_op_0x84) are types of this file; parse them by name. Conversation state machine (documentation only): 5 states, 20 transitions, initial state `s0`.'
seq:
  - id: message
    type:
      switch-on: selector
      cases:
        4: to_device_op_0x04
        5: to_device_op_0x05
        1: to_device_op_0x01
        16: to_device_op_0x10
        15: to_device_op_0x0f
        3: to_device_op_0x03
        2: to_device_op_0x02
        6: to_device_op_0x06
instances:
  selector:
    pos: 7
    type: u1
types:
  to_device_op_0x04:
    seq:
      - id: field_00
        doc: 'counter, step 1, shared across types'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x06]
      - id: field_03
        type: u1
        enum: to_device_op_0x04_field_03
      - id: field_04
        contents: [0x04]
      - id: field_05
        type: u2be
      - id: field_06
        type: u2be
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x05:
    seq:
      - id: field_00
        doc: 'counter, step 1, shared across types'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x06]
      - id: field_03
        type: u1
        enum: to_device_op_0x05_field_03
      - id: field_04
        contents: [0x05]
      - id: field_05
        contents: [0x00]
      - id: field_06
        type: u2le
      - id: field_07
        contents: [0x00]
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x01:
    seq:
      - id: field_00
        doc: 'counter, step 1, shared across types'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x06]
      - id: field_03
        type: u1
        enum: to_device_op_0x01_field_03
      - id: field_04
        contents: [0x01]
      - id: field_05
        type: u2be
      - id: field_06
        type: u2be
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x10_body:
    doc: 'The bytes measured by `field_02`.'
    seq:
      - id: field_03
        type: u1
        enum: to_device_op_0x10_field_03
      - id: field_04
        contents: [0x10]
      - id: field_05
        type: u2be
      - id: field_06
        contents: [0x00]
      - id: field_07
        type: u1
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x10:
    doc: 'Fields kept as documentation only: field_08 (offset 19, width 4).'
    seq:
      - id: field_00
        doc: 'counter, step 1, shared across types'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2be
      - id: body
        type: to_device_op_0x10_body
        size: field_02
  to_device_op_0x0f:
    seq:
      - id: field_00
        doc: 'counter, step 1, shared across types'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x08]
      - id: field_03
        type: u1
        enum: to_device_op_0x0f_field_03
      - id: field_04
        contents: [0x0f]
      - id: field_05
        type: u2be
      - id: field_06
        type: u2be
        enum: to_device_op_0x0f_field_06
      - id: field_07
        contents: [0x01]
      - id: field_08
        type: u1
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x03:
    seq:
      - id: field_00
        doc: 'counter, step 1, shared across types'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x06]
      - id: field_03
        type: u1
        enum: to_device_op_0x03_field_03
      - id: field_04
        contents: [0x03]
      - id: field_05
        type: u2be
      - id: field_06
        type: u2be
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x02:
    seq:
      - id: field_00
        doc: 'counter, step 1, shared across types'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x06]
      - id: field_03
        type: u1
        enum: to_device_op_0x02_field_03
      - id: field_04
        contents: [0x02]
      - id: field_05
        type: u2be
      - id: field_06
        type: u2be
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x06:
    seq:
      - id: field_00
        doc: 'counter, step 1, shared across types'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x06]
      - id: field_03
        type: u1
        enum: to_device_op_0x06_field_03
      - id: field_04
        contents: [0x06]
      - id: field_05
        type: u4be
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x04_body:
    doc: 'The bytes measured by `field_02`.'
    seq:
      - id: field_03
        doc: 'echo of the request field `field_03`'
        type: u1
      - id: field_04
        contents: [0x04]
      - id: field_05
        size: 5
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x04:
    doc: 'Fields kept as documentation only: field_06 (offset 27, width 2).'
    seq:
      - id: field_00
        doc: 'echo of the request field `field_00`'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2be
      - id: body
        type: from_device_op_0x04_body
        size: field_02
  from_device_op_0x05:
    seq:
      - id: field_00
        doc: 'echo of the request field `field_00`'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x06]
      - id: field_03
        doc: 'echo of the request field `field_03`'
        type: u1
      - id: field_04
        contents: [0x05]
      - id: field_05
        contents: [0x00]
      - id: field_06
        doc: 'echo of the request field `field_06`'
        type: u2le
      - id: field_07
        contents: [0x00]
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x01_body:
    doc: 'The bytes measured by `field_02`.'
    seq:
      - id: field_03
        doc: 'echo of the request field `field_03`'
        type: u1
      - id: field_04
        contents: [0x01]
      - id: field_05
        contents: [0x02]
      - id: field_06
        type: u2be
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x01:
    seq:
      - id: field_00
        doc: 'echo of the request field `field_00`'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2be
      - id: body
        type: from_device_op_0x01_body
        size: field_02
  from_device_op_0x10:
    seq:
      - id: field_00
        doc: 'echo of the request field `field_00`'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x06]
      - id: field_03
        doc: 'echo of the request field `field_03`'
        type: u1
      - id: field_04
        contents: [0x10]
      - id: field_05
        doc: 'echo of the request field `field_05`'
        type: u2be
      - id: field_06
        type: u2be
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x0f:
    seq:
      - id: field_00
        doc: 'echo of the request field `field_00`'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x06]
      - id: field_03
        doc: 'echo of the request field `field_03`'
        type: u1
      - id: field_04
        contents: [0x0f]
      - id: field_05
        doc: 'echo of the request field `field_05`'
        type: u2be
      - id: field_06
        doc: 'echo of the request field `field_06`'
        type: u2be
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x03_body:
    doc: 'The bytes measured by `field_02`.'
    seq:
      - id: field_03
        doc: 'echo of the request field `field_03`'
        type: u1
      - id: field_04
        contents: [0x03]
      - id: field_05
        type: u1
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x03:
    doc: 'Fields kept as documentation only: field_06 (offset 24, width 3), field_07 (offset 27, width 1).'
    seq:
      - id: field_00
        doc: 'echo of the request field `field_00`'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2be
      - id: body
        type: from_device_op_0x03_body
        size: field_02
  from_device_op_0x02_body:
    doc: 'The bytes measured by `field_02`.'
    seq:
      - id: field_03
        doc: 'echo of the request field `field_03`'
        type: u1
      - id: field_04
        contents: [0x02]
      - id: field_05
        contents: [0x02]
      - id: field_06
        type: u2be
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x02:
    seq:
      - id: field_00
        doc: 'echo of the request field `field_00`'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2be
      - id: body
        type: from_device_op_0x02_body
        size: field_02
  from_device_op_0x06:
    seq:
      - id: field_00
        doc: 'echo of the request field `field_00`'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x06]
      - id: field_03
        doc: 'echo of the request field `field_03`'
        type: u1
      - id: field_04
        contents: [0x06]
      - id: field_05
        doc: 'echo of the request field `field_05`'
        type: u4be
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x84:
    seq:
      - id: field_00
        doc: 'counter, step 1, shared across types'
        type: u2be
      - id: field_01
        contents: [0x00, 0x00]
      - id: field_02
        contents: [0x00, 0x03]
      - id: field_03
        type: u1
      - id: field_04
        contents: [0x84]
      - id: field_05
        contents: [0x03]
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
enums:
  to_device_op_0x04_field_03:
    1: v_1
    2: v_2
    3: v_3
  to_device_op_0x05_field_03:
    1: v_1
    2: v_2
    3: v_3
  to_device_op_0x01_field_03:
    1: v_1
    2: v_2
    3: v_3
  to_device_op_0x10_field_03:
    1: v_1
    2: v_2
    3: v_3
  to_device_op_0x0f_field_03:
    1: v_1
    2: v_2
    3: v_3
  to_device_op_0x0f_field_06:
    1: v_1
    2: v_2
    3: v_3
    4: v_4
    5: v_5
    6: v_6
    7: v_7
  to_device_op_0x03_field_03:
    1: v_1
    2: v_2
    3: v_3
  to_device_op_0x02_field_03:
    1: v_1
    2: v_2
    3: v_3
  to_device_op_0x06_field_03:
    1: v_1
    2: v_2
    3: v_3
