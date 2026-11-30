meta:
  id: crcframe
doc: 'The top-level type parses client_to_device messages. Types of the other direction (from_device_op_0x81, from_device_op_0x84, from_device_op_0x82, from_device_op_0x83) are types of this file; parse them by name. Conversation state machine (documentation only): 6 states, 8 transitions, initial state `s0`.'
seq:
  - id: message
    type:
      switch-on: selector
      cases:
        1: to_device_op_0x01
        4: to_device_op_0x04
        2: to_device_op_0x02
        3: to_device_op_0x03
instances:
  selector:
    pos: 6
    type: u1
types:
  to_device_op_0x01:
    seq:
      - id: field_00
        contents: [0xa5]
      - id: field_01
        contents: [0x09]
      - id: field_02
        contents: [0x00, 0x00, 0x00, 0x00]
      - id: field_03
        contents: [0x01]
      - id: field_04
        contents: [0x00, 0x02, 0xdd, 0xcc]
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x04:
    seq:
      - id: field_00
        contents: [0xa5]
      - id: field_01
        contents: [0x08]
      - id: field_02
        doc: 'session id, assigned by the device'
        type: u4be
      - id: field_03
        contents: [0x04]
      - id: field_04
        doc: 'counter, step varies'
        type: u1
      - id: field_05
        doc: 'checksum crc16 (poly 0x8005, init 0xffff, refin true, refout true, xorout 0x0), over bytes from 0 up to this field, at the end of the message'
        type: u2le
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x02:
    seq:
      - id: field_00
        contents: [0xa5]
      - id: field_01
        contents: [0x0b]
      - id: field_02
        doc: 'session id, assigned by the device'
        type: u4be
      - id: field_03
        contents: [0x02]
      - id: field_04
        doc: 'counter, step varies, shared across types'
        type: u1
      - id: field_05
        contents: [0x00]
      - id: field_06
        type: u2le
      - id: field_07
        doc: 'checksum crc16 (poly 0x8005, init 0xffff, refin true, refout true, xorout 0x0), over bytes from 0 up to this field, at the end of the message'
        type: u2le
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x03:
    seq:
      - id: field_00
        contents: [0xa5]
      - id: field_01
        contents: [0x0c]
      - id: field_02
        doc: 'session id, assigned by the device'
        type: u4be
      - id: field_03
        contents: [0x03]
      - id: field_04
        doc: 'counter, step varies, shared across types'
        type: u1
      - id: field_05
        contents: [0x00]
      - id: field_06
        size: 3
      - id: field_07
        doc: 'checksum crc16 (poly 0x8005, init 0xffff, refin true, refout true, xorout 0x0), over bytes from 0 up to this field, at the end of the message'
        type: u2le
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x81:
    seq:
      - id: field_00
        contents: [0xa5]
      - id: field_01
        contents: [0x09]
      - id: field_02
        doc: 'session id, assigned by the device'
        type: u4be
      - id: field_03
        contents: [0x81]
      - id: field_04
        contents: [0x00, 0x00]
      - id: field_05
        doc: 'checksum crc16 (poly 0x8005, init 0xffff, refin true, refout true, xorout 0x0), over bytes from 0 up to this field, at the end of the message'
        type: u2le
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x84:
    seq:
      - id: field_00
        contents: [0xa5]
      - id: field_01
        contents: [0x09]
      - id: field_02
        doc: 'session id, assigned by the device'
        type: u4be
      - id: field_03
        contents: [0x84]
      - id: field_04
        doc: 'echo of the request field `field_04`'
        type: u1
      - id: field_05
        contents: [0x00]
      - id: field_06
        doc: 'checksum crc16 (poly 0x8005, init 0xffff, refin true, refout true, xorout 0x0), over bytes from 0 up to this field, at the end of the message'
        type: u2le
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x82_body:
    doc: 'The bytes measured by `field_01`.'
    seq:
      - id: field_02
        doc: 'session id, assigned by the device'
        type: u4be
      - id: field_03
        contents: [0x82]
      - id: field_04
        size: 3
      - id: field_05
        doc: 'checksum crc16 (poly 0x8005, init 0xffff, refin true, refout true, xorout 0x0), over bytes from 0 up to this field, at the end of the message'
        type: u2le
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x82:
    seq:
      - id: field_00
        contents: [0xa5]
      - id: field_01
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u1
      - id: body
        type: from_device_op_0x82_body
        size: field_01
  from_device_op_0x83:
    seq:
      - id: field_00
        contents: [0xa5]
      - id: field_01
        contents: [0x0c]
      - id: field_02
        doc: 'session id, assigned by the device'
        type: u4be
      - id: field_03
        contents: [0x83]
      - id: field_04
        doc: 'echo of the request field `field_04`'
        type: u1
      - id: field_05
        contents: [0x00]
      - id: field_06
        size: 3
      - id: field_07
        doc: 'checksum crc16 (poly 0x8005, init 0xffff, refin true, refout true, xorout 0x0), over bytes from 0 up to this field, at the end of the message'
        type: u2le
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
