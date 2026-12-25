# Native adapter regression fixtures

These are synthetic test assets, not recordings of a person or a remote session.

- `red.h264`, `blue.h264`: one 32x24 red / 48x32 blue frame, generated with FFmpeg's `color` source and libx264 (`-preset ultrafast -tune zerolatency -pix_fmt yuv420p -frames:v 1 -f h264`). They exercise VideoToolbox output and an SPS/resolution change.
- `tone.aac`, `tone.mp3`: a 440 Hz, 48 kHz synthetic sine, encoded in stereo with FFmpeg AAC / libmp3lame (`-frames:a 1`); MP3 has no ID3 or Xing header. They exercise AudioToolbox's packet decoders.
- `print.xps`: a minimal XPS OPC package with one fixed page and a red rectangle, generated with Python's `zipfile`. It exercises XPS-to-PDF conversion without submitting a print job.

The ordinary tests never open a microphone, camera, physical serial port, card or printer. The serial integration test uses a pseudo-terminal pair. The XPS test is explicitly ignored unless the MuPDF packaging dependency is installed.
