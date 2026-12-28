"""Script tự động tách bộ sprite UI & Icon (Pillow bounding-box) cho giao diện OGK Đồng hành.

Đọc 4 ảnh nguồn (`ui_components.png`, `logo_and_icons.png`, `background.jpg/png`,
tùy chọn `mockup_layout.jpg/png` để lấy avatar mẫu) và xuất từng tài nguyên PNG trong suốt
sắc nét vào `agent/os_tray/assets/ui/`.

Cách chạy lại khi cần thay bộ hình:
    python -m agent.os_tray.extract_ui_assets \
        --components path/to/ui_components.png \
        --icons path/to/logo_and_icons.png \
        --background path/to/background.jpg \
        --mockup path/to/mockup_layout.jpg
"""

from __future__ import annotations

import argparse
from pathlib import Path

from PIL import Image, ImageDraw

DEFAULT_OUT_DIR = Path(__file__).resolve().parent / "assets" / "ui"

COMPONENT_NAMES: tuple[tuple[str, ...], ...] = (
    ("btn_blue", "btn_orange", "btn_teal", "btn_red"),
    ("progress_track", "progress_bar_sample", "badge_ribbon"),
    ("tab_active", "pill_navy", "input_box"),
)

ICON_NAMES: tuple[tuple[str, ...], ...] = (
    ("logo_ogk",),
    ("icon_clock", "icon_chart", "icon_shield_heart"),
    ("icon_clock_plus", "icon_alert_orange", "icon_gear_lock"),
    ("icon_gamepad", "icon_check_green", "icon_shield_111"),
)

POPUP_ICON_NAMES: tuple[tuple[str, ...], ...] = (
    ("icon_domain", "icon_app", "icon_book_pencil"),
    ("icon_chalkboard", "icon_star_heart", "icon_note_pencil"),
)

PROGRESS_SHEET_NAMES: tuple[tuple[str, ...], ...] = (
    ("pb_track",),
    ("pb_fill",),
    ("pb_thumb",),
)


def _find_1d_bands(mask: list[bool], *, min_len: int = 10) -> list[tuple[int, int]]:
    bands: list[tuple[int, int]] = []
    in_band = False
    start = 0
    for idx, active in enumerate(mask):
        if active and not in_band:
            in_band = True
            start = idx
        elif not active and in_band:
            in_band = False
            if idx - start >= min_len:
                bands.append((start, idx))
    if in_band and len(mask) - start >= min_len:
        bands.append((start, len(mask)))
    return bands


def _tight_crop_rgba(im: Image.Image, box: tuple[int, int, int, int], *, alpha_thresh: int = 4, pad: int = 2) -> Image.Image:
    """Cắt khít vùng alpha thật (giữ trọn hiệu ứng đổ bóng & phát sáng mềm)."""
    sub = im.crop(box)
    alpha = sub.getchannel("A")
    # Tạo mặt nạ ngưỡng thấp (alpha > alpha_thresh) để không cắt lẹm bóng đổ mềm
    mask = alpha.point(lambda a: 255 if a > alpha_thresh else 0)
    bbox = mask.getbbox()
    if bbox is None:
        return sub
    x0 = max(0, bbox[0] - pad)
    y0 = max(0, bbox[1] - pad)
    x1 = min(sub.width, bbox[2] + pad)
    y1 = min(sub.height, bbox[3] + pad)
    return sub.crop((x0, y0, x1, y1))


def slice_grid_sheet(
    src_path: Path,
    row_names: tuple[tuple[str, ...], ...],
    out_dir: Path,
    *,
    band_alpha_thresh: int = 12,
    crop_alpha_thresh: int = 4,
) -> dict[str, Path]:
    """Tự động phát hiện hàng/cột bằng hình chiếu alpha và xuất từng sprite PNG riêng biệt."""
    im = Image.open(src_path).convert("RGBA")
    w, h = im.size
    px = im.load()

    row_mask = [any(px[x, y][3] > band_alpha_thresh for x in range(w)) for y in range(h)]
    ybands = _find_1d_bands(row_mask, min_len=12)
    if len(ybands) != len(row_names):
        raise ValueError(
            f"Số hàng phát hiện ({len(ybands)}) trong {src_path.name} không khớp thiết kế ({len(row_names)})."
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    for row_idx, (y0, y1) in enumerate(ybands):
        # Nới biên Y thêm một chút để giữ nguyên bóng đổ mềm ở mép trên/dưới
        py0 = max(0, y0 - 12)
        py1 = min(h, y1 + 12)
        col_mask = [any(px[x, y][3] > band_alpha_thresh for y in range(y0, y1)) for x in range(w)]
        xbands = _find_1d_bands(col_mask, min_len=10)
        expected_cols = row_names[row_idx]
        if len(xbands) > len(expected_cols):
            # Tự động lọc bỏ vệt watermark góc rất nhỏ bằng tổng mật độ điểm ảnh đục (alpha > 80)
            scored = []
            for bx0, bx1 in xbands:
                mass = sum(1 for x in range(bx0, bx1) for y in range(y0, y1) if px[x, y][3] > 80)
                scored.append((mass, (bx0, bx1)))
            scored.sort(key=lambda item: item[0], reverse=True)
            xbands = sorted([b for _, b in scored[: len(expected_cols)]], key=lambda b: b[0])
        if len(xbands) != len(expected_cols):
            raise ValueError(
                f"Hàng {row_idx} trong {src_path.name} có {len(xbands)} cột, cần {len(expected_cols)}."
            )
        for col_idx, (x0, x1) in enumerate(xbands):
            px0 = max(0, x0 - 12)
            px1 = min(w, x1 + 12)
            name = expected_cols[col_idx]
            sprite = _tight_crop_rgba(im, (px0, py0, px1, py1), alpha_thresh=crop_alpha_thresh, pad=2)
            out_path = out_dir / f"{name}.png"
            sprite.save(out_path, format="PNG")
            written[name] = out_path

    return written


def extract_progress_parts(sample_bar_path: Path, out_dir: Path) -> tuple[Path, Path]:
    """Tách riêng phần thanh nạp xanh dương và nút trượt phát sáng từ `progress_bar_sample.png`."""
    bar = Image.open(sample_bar_path).convert("RGBA")
    w, h = bar.size
    px = bar.load()

    # Tìm tâm ngang của nút trượt phát sáng (phần có chiều cao lớn nhất và độ sáng trắng-cyan cao ở giữa)
    col_heights = []
    for x in range(w):
        ys = [y for y in range(h) if px[x, y][3] > 80]
        col_heights.append((max(ys) - min(ys) + 1) if ys else 0)
    max_h = max(col_heights)
    # Vùng nút trượt là đoạn có chiều cao gần max_h (> 85% max_h)
    thumb_xs = [x for x, ch in enumerate(col_heights) if ch >= int(max_h * 0.84)]
    tx0 = max(0, min(thumb_xs) - 8)
    tx1 = min(w, max(thumb_xs) + 9)

    thumb = _tight_crop_rgba(bar, (tx0, 0, tx1, h), alpha_thresh=4, pad=2)
    thumb_path = out_dir / "progress_thumb.png"
    thumb.save(thumb_path, format="PNG")

    # Phần thanh nạp xanh dương nằm bên trái nút trượt
    fill_end = max(16, min(thumb_xs) + 2)
    fill_raw = _tight_crop_rgba(bar, (0, 0, fill_end, h), alpha_thresh=12, pad=1)
    fill_path = out_dir / "progress_fill.png"
    fill_raw.save(fill_path, format="PNG")
    return fill_path, thumb_path


def extract_child_avatar(mockup_path: Path, out_dir: Path) -> Path:
    """Tách avatar bé trai bo góc tròn mềm từ góc trên bên trái của `mockup_layout`."""
    im = Image.open(mockup_path).convert("RGBA")
    w, h = im.size
    # Tọa độ tương đối của ô vuông avatar trên mockup 1024x576 (~x: 37..81, y: 40..84)
    x0 = int(round(w * (37 / 1024)))
    y0 = int(round(h * (40 / 576)))
    x1 = int(round(w * (81 / 1024)))
    y1 = int(round(h * (84 / 576)))
    av = im.crop((x0, y0, x1, y1)).resize((96, 96), Image.Resampling.LANCZOS)

    # Bo góc tròn mềm + viền trắng sáng
    mask = Image.new("L", (96, 96), 0)
    mdraw = ImageDraw.Draw(mask)
    mdraw.rounded_rectangle([0, 0, 95, 95], radius=22, fill=255)
    rounded = Image.new("RGBA", (96, 96), (0, 0, 0, 0))
    rounded.paste(av, (0, 0), mask)
    border_draw = ImageDraw.Draw(rounded)
    border_draw.rounded_rectangle([1, 1, 94, 94], radius=21, outline=(255, 255, 255, 210), width=3)

    out_path = out_dir / "avatar_child.png"
    rounded.save(out_path, format="PNG")
    return out_path


def extract_all(
    *,
    components_path: Path | None = None,
    icons_path: Path | None = None,
    background_path: Path | None = None,
    mockup_path: Path | None = None,
    popup_icons_path: Path | None = None,
    progress_sheet_path: Path | None = None,
    out_dir: Path = DEFAULT_OUT_DIR,
) -> dict[str, Path]:
    """Chạy toàn bộ quy trình cắt sprite & xuất nền vào `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    outputs: dict[str, Path] = {}
    if components_path is not None:
        outputs.update(slice_grid_sheet(components_path, COMPONENT_NAMES, out_dir))
        fill_p, thumb_p = extract_progress_parts(outputs["progress_bar_sample"], out_dir)
        outputs["progress_fill"] = fill_p
        outputs["progress_thumb"] = thumb_p

    if icons_path is not None:
        outputs.update(slice_grid_sheet(icons_path, ICON_NAMES, out_dir))

    if progress_sheet_path is not None:
        outputs.update(slice_grid_sheet(progress_sheet_path, PROGRESS_SHEET_NAMES, out_dir))

    if popup_icons_path is not None:
        outputs.update(slice_grid_sheet(popup_icons_path, POPUP_ICON_NAMES, out_dir))

    if background_path is not None:
        bg_im = Image.open(background_path).convert("RGBA")
        bg_out = out_dir / "background.png"
        bg_im.save(bg_out, format="PNG")
        outputs["background"] = bg_out

    if mockup_path is not None and mockup_path.exists():
        outputs["avatar_child"] = extract_child_avatar(mockup_path, out_dir)

    return outputs


def main() -> None:
    parser = argparse.ArgumentParser(description="Tách sprite UI & Icon cho OGK Đồng hành")
    parser.add_argument("--components", type=Path, default=None, help="Đường dẫn ảnh ui_components.png")
    parser.add_argument("--icons", type=Path, default=None, help="Đường dẫn ảnh logo_and_icons.png")
    parser.add_argument("--background", type=Path, default=None, help="Đường dẫn ảnh background.jpg/png")
    parser.add_argument("--mockup", type=Path, default=None, help="Đường dẫn ảnh mockup_layout.jpg (tùy chọn lấy avatar)")
    parser.add_argument("--popup-icons", type=Path, default=None, help="Đường dẫn ảnh popup_icons.png (lưới 3x2)")
    parser.add_argument("--progress-sheet", type=Path, default=None, help="Đường dẫn ảnh thanh tiến trình 3 hàng tách riêng")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT_DIR, help="Thư mục xuất PNG")
    args = parser.parse_args()

    result = extract_all(
        components_path=args.components,
        icons_path=args.icons,
        background_path=args.background,
        mockup_path=args.mockup,
        popup_icons_path=args.popup_icons,
        progress_sheet_path=args.progress_sheet,
        out_dir=args.out,
    )
    print(f"Đã xuất thành công {len(result)} tài nguyên PNG vào {args.out}:")
    for name, path in sorted(result.items()):
        im = Image.open(path)
        print(f"  - {name:22s}: {im.size[0]:4d}x{im.size[1]:4d} ({im.mode}) -> {path.name}")


if __name__ == "__main__":
    main()
