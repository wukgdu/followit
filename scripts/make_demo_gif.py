from PIL import Image, ImageDraw, ImageFont
import os

W, H = 1200, 540
OUTER = (7, 11, 20)
WIN = (13, 17, 23)
TITLEBAR = (22, 27, 34)
BORDER = (48, 54, 61)
TEXT = (201, 209, 217)
MUTED = (139, 148, 158)
DOT_RED = (255, 95, 86)
DOT_YELLOW = (255, 189, 46)
DOT_GREEN = (39, 201, 63)

FONT_REG = "/usr/share/fonts/fira-code/FiraCode-Regular.ttf"
font = ImageFont.truetype(FONT_REG, 21)
font_small = ImageFont.truetype(FONT_REG, 19)
font_title = ImageFont.truetype(FONT_REG, 16)
font_label = ImageFont.truetype(FONT_REG, 14)

X0 = 58
Y0 = 102
LINE_H = 31

TARGET = "8.8.8.8"

# Exact output shapes matching followit's formatters (plain text, no colors).
trace_output = [
    f"followit trace  {TARGET} ({TARGET})  protocol: icmp  max-hops: 30  probes: 2",
    " 1  192.168.1.1  1.032 ms  1.148 ms",
    " 2  10.24.0.1  3.774 ms  3.912 ms",
    " 3  198.51.100.17  8.310 ms  8.560 ms",
    " 4  203.0.113.9  12.002 ms  12.184 ms",
    f" 5  {TARGET}  15.702 ms  16.041 ms",
]

mtr_output = [
    f"followit mtr  {TARGET} ({TARGET})  protocol: icmp  cycles: 5",
    "TTL  Host            Loss%   Snt      Last       Avg      Best      Wrst     StDev",
    "  1  192.168.1.1      0.0%     5     1.032     1.148     0.982     1.402     0.153",
    "  2  10.24.0.1        0.0%     5     3.774     3.912     3.682     4.105     0.154",
    "  3  198.51.100.17    0.0%     5     8.310     8.560     8.203     9.012     0.280",
    "  4  203.0.113.9      0.0%     5    12.002    12.184    11.873    12.650     0.280",
    f"  5  {TARGET}          0.0%     5    15.702    15.831    15.489    16.041     0.189",
]

ping_output = [
    f"followit ping  {TARGET} ({TARGET})  protocol: icmp  payload: 56 bytes",
    f"64 bytes from {TARGET}: icmp_seq=0 ttl=56 time=15.702 ms",
    f"64 bytes from {TARGET}: icmp_seq=1 ttl=56 time=16.041 ms",
    f"64 bytes from {TARGET}: icmp_seq=2 ttl=56 time=15.489 ms",
    f"64 bytes from {TARGET}: icmp_seq=3 ttl=56 time=15.831 ms",
    "",
    f"--- {TARGET} ping statistics ---",
    "4 packets transmitted, 4 received, 0.0% packet loss",
    "rtt min/avg/max = 15.489/15.831/16.041 ms",
]


def tui_table_row(marker, host, last, avg, best, worst, stdev, loss=0.0, snt=5):
    return (
        f"{marker:>3}  {host:<16}  {loss:5.1f}%  {snt:4d}  "
        f"{last:8.3f}  {avg:8.3f}  {best:8.3f}  {worst:8.3f}  {stdev:8.3f}"
    )


tui_hops = [
    ("192.168.1.1", 1.032, 1.148, 0.982, 1.402, 0.153),
    ("10.24.0.1", 3.774, 3.912, 3.682, 4.105, 0.154),
    ("198.51.100.17", 8.310, 8.560, 8.203, 9.012, 0.280),
    ("203.0.113.9", 12.002, 12.184, 11.873, 12.650, 0.280),
    (TARGET, 15.702, 15.831, 15.489, 16.041, 0.189),
]


def tui_lines(selected, paused=False):
    state = "paused" if paused else "running"
    lines = [
        f"followit mtr  {TARGET} ({TARGET})  protocol: icmp  cycles: 5  state: {state}",
        "",
        f"{'TTL':>3}  {'Host':<16}  {'Loss%':>6}  {'Snt':>4}  {'Last':>8}  {'Avg':>8}  {'Best':>8}  {'Wrst':>8}  {'StDev':>8}",
    ]
    for i, (host, last, avg, best, worst, stdev) in enumerate(tui_hops):
        marker = f">{i + 1:2d}" if i == selected else f"{i + 1:3d}"
        lines.append(tui_table_row(marker, host, last, avg, best, worst, stdev))
    lines += [
        "",
        f"TTL {selected + 1} hosts: {tui_hops[selected][0]}",
        "",
        "↑/↓/j/k select  q/ctrl+c quit  p/space pause/resume  r reset  m MPLS  (rDNS off)",
    ]
    return lines


# Illustrative MTR TUI view (default `followit mtr` on a TTY, without --rdns).
tui_output = tui_lines(0)

trace_tui_hops = [
    ("192.168.1.1", "1.032 ms", "1.148 ms"),
    ("10.24.0.1", "3.774 ms", "3.912 ms"),
    ("198.51.100.17", "8.310 ms", "8.560 ms"),
    ("203.0.113.9", "12.002 ms", "12.184 ms"),
    (TARGET, "15.702 ms", "16.041 ms"),
]


def trace_tui_lines(selected):
    lines = [
        f"followit trace  {TARGET} ({TARGET})  protocol: icmp  max-hops: 30  probes: 2  state: running",
        "",
        f"{'TTL':>3}  Probes",
    ]
    for i, (host, rtt1, rtt2) in enumerate(trace_tui_hops):
        marker = f">{i + 1:2d}" if i == selected else f"{i + 1:3d}"
        lines.append(f"{marker:>3}  {host}  {rtt1}  {rtt2}")
    host, rtt1, rtt2 = trace_tui_hops[selected]
    lines += [
        "",
        f"TTL {selected + 1} probes: #1 {host} {rtt1}, #2 {host} {rtt2}",
        "",
        "↑/↓/j/k select  q/ctrl+c quit  m MPLS  (rDNS off)",
    ]
    return lines


trace_tui_output = trace_tui_lines(0)


def base_window():
    im = Image.new("RGB", (W, H), OUTER)
    d = ImageDraw.Draw(im)
    # soft outer frame
    d.rounded_rectangle(
        (16, 16, W - 16, H - 16), radius=20, fill=WIN, outline=BORDER, width=2
    )
    # title bar
    d.rounded_rectangle((16, 16, W - 16, 68), radius=20, fill=TITLEBAR)
    d.rectangle((16, 44, W - 16, 68), fill=TITLEBAR)
    d.line((16, 68, W - 16, 68), fill=BORDER, width=1)
    # macOS-style traffic-light window buttons (window chrome only; CLI text stays plain).
    for cx, col in ((44, DOT_RED), (68, DOT_YELLOW), (92, DOT_GREEN)):
        d.ellipse((cx - 7, 35, cx + 7, 49), fill=col)
    title = "followit  |  trace / mtr / ping"
    tw = d.textlength(title, font=font_title)
    d.text(((W - tw) / 2, 33), title, font=font_title, fill=MUTED)
    label = "illustrative demo"
    lw = d.textlength(label, font=font_label)
    d.text((W - 34 - lw, 35), label, font=font_label, fill=(90, 98, 110))
    return im


def render_frame(command=None, typed_chars=None, output_lines=(), show_cursor=False):
    im = base_window()
    d = ImageDraw.Draw(im)
    y = Y0
    if command is not None:
        shown = command if typed_chars is None else command[:typed_chars]
        d.text((X0, y), "$", font=font, fill=TEXT)
        prompt_w = d.textlength("$", font=font)
        cmd_x = X0 + prompt_w + d.textlength(" ", font=font)
        d.text((cmd_x, y), shown, font=font, fill=TEXT)
        if show_cursor:
            cx = cmd_x + d.textlength(shown, font=font)
            d.rectangle((cx + 1, y + 2, cx + 13, y + 24), fill=TEXT)
        y += LINE_H
    for text in output_lines:
        if text:
            line_font = font_small if font.getlength(text) > W - 2 * X0 else font
            d.text((X0, y), text, font=line_font, fill=TEXT)
        y += LINE_H
    return im


# (command, output lines, final hold ms, typing frame ms, output reveal ms)
scenes = [
    # Report trace: waits for probes, then prints the full grouped output.
    (f"sudo followit trace --report {TARGET}", trace_output, 1800, 35, 0),
    # Streaming trace prints each hop line as it completes.
    (f"sudo followit trace --stream -q 2 -w 1s {TARGET}", trace_output, 2500, 35, 130),
    # Interactive trace TUI (also the default for a single target on a TTY).
    (f"sudo followit trace --tui -q 2 {TARGET}", trace_tui_output, 2600, 35, 45),
    # --report waits for all cycles and then prints the final table at once.
    (f"sudo followit mtr --report -c 5 {TARGET}", mtr_output, 3000, 35, 0),
    (f"sudo followit ping -c 4 {TARGET}", ping_output, 2900, 35, 120),
    (f"sudo followit mtr {TARGET}", tui_output, 3600, 35, 45),
]

frames = []
delays = []

# Poster first frame: report trace complete.
frames.append(render_frame(scenes[0][0], None, scenes[0][1]))
delays.append(scenes[0][2])

# Animate --stream, trace TUI, --report, ping, MTR TUI, then --report trace again
# so the loop returns seamlessly to the completed report poster frame.
for idx in (1, 2, 3, 4, 5, 0):
    cmd, output, hold_ms, type_ms, reveal_ms = scenes[idx]
    frames.append(render_frame(cmd, 0, (), show_cursor=True))
    delays.append(250)
    for n in range(2, len(cmd) + 1, 2):
        frames.append(render_frame(cmd, n, (), show_cursor=True))
        delays.append(type_ms)
    frames.append(render_frame(cmd, len(cmd), (), show_cursor=False))
    delays.append(180)
    if idx in (0, 3):
        # Report trace and mtr --report block until probes/cycles finish and
        # then print their complete result at once (not line by line).
        delays[-1] = 900 if idx == 0 else 1600
        frames.append(render_frame(cmd, None, output))
        delays.append(hold_ms)
        continue
    for k in range(1, len(output) + 1):
        frames.append(render_frame(cmd, None, output[:k]))
        delays.append(reveal_ms)
    if idx == 2:
        # Trace TUI interaction: move the selected hop down with j/↓.
        delays[-1] = 650
        for selected in (1, 2, 3, 4):
            frames.append(render_frame(cmd, None, trace_tui_lines(selected)))
            delays.append(300)
        delays.append(1400)
    elif idx == 5:
        # MTR TUI interaction: move the selected hop down with j/↓, then pause and resume.
        delays[-1] = 650
        for selected in (1, 2, 3, 4):
            frames.append(render_frame(cmd, None, tui_lines(selected)))
            delays.append(300)
        frames.append(render_frame(cmd, None, tui_lines(4, paused=True)))
        delays.append(900)
        frames.append(render_frame(cmd, None, tui_lines(4, paused=False)))
        delays.append(1400)
    else:
        delays[-1] = hold_ms

# Build a shared palette from representative frames.
rep_frames = [render_frame(cmd, None, output) for cmd, output, *_ in scenes]
rep_frames.append(render_frame(scenes[1][0], 18, (), show_cursor=True))
rep = Image.new("RGB", (W, H * len(rep_frames)))
for i, fr in enumerate(rep_frames):
    rep.paste(fr, (0, i * H))
palette = rep.quantize(colors=64, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)

p_frames = [fr.quantize(palette=palette, dither=Image.Dither.NONE) for fr in frames]
repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
out_dir = os.path.join(repo_root, "assets")
os.makedirs(out_dir, exist_ok=True)
out = os.path.join(out_dir, "demo.gif")
p_frames[0].save(
    out,
    save_all=True,
    append_images=p_frames[1:],
    duration=delays,
    loop=0,
    optimize=True,
    disposal=1,
)
print("wrote", out, "frames=", len(p_frames), "bytes=", os.path.getsize(out))
