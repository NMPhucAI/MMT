"""Bộ dựng đồ họa Casual 3D Game UI (glossy 2.5D, 9-slice, kính mờ Frosted Navy, HiDPI) cho OGK Đồng hành.

Tách biệt hoàn toàn lớp dựng hình Pillow (`RGBA`) khỏi Tkinter để:
- Nút bấm, thẻ trắng, thanh tiến trình phát sáng và ruy-băng "Báo lỗi" hòa trộn alpha mượt mà trên
  nền `background.png` mà KHÔNG bị viền hộp chữ nhật cứng của Tkinter.
- Dựng chữ tiếng Việt sắc nét bằng font hệ thống (`Be Vietnam Pro` / `Nunito` / `Segoe UI Bold`)
  với kỹ thuật siêu lấy mẫu 2x (supersampling) và đổ bóng/viền chữ tương phản cao.
- Tự động dự phòng (fallback) an toàn nếu chạy trong môi trường kiểm thử không có đủ ảnh.
"""

from __future__ import annotations

from functools import lru_cache
import logging
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageEnhance, ImageFilter, ImageFont

logger = logging.getLogger(__name__)

ASSETS_UI_DIR = Path(__file__).resolve().parent / "assets" / "ui"

# Bảng màu chuẩn theo Design System OGK Đồng hành
PALETTE = {
    "primary": "#1E88FF",
    "primary_light": "#38B6FF",
    "warning": "#FF9800",
    "warning_dark": "#F57C00",
    "teal": "#1AB394",
    "teal_dark": "#0F8A73",
    "danger": "#E53935",
    "danger_dark": "#C62828",
    "navy_sidebar": "#0E243D",
    "card_bg": "#FFFFFF",
    "text_dark": "#0F172A",
    "text_muted": "#475569",
    "chip_bg": "#E6F3FF",
    "chip_text": "#1E3A5F",
    # Tab Minh bạch & An toàn
    "privacy_yes_bg": "#E8FBF3",
    "privacy_yes_title": "#0F8A73",
    "privacy_no_bg": "#FFF0F0",
    "privacy_no_title": "#C62828",
    "privacy_111_bg": "#EAF4FF",
    "privacy_111_title": "#1565C0",
    # Popup Xin thêm giờ (xanh dương) & Báo chặn nhầm (cam)
    "popup_blue_bg": "#F7FBFF",
    "popup_orange_bg": "#FFFBF5",
}

_FONT_CANDIDATES_BOLD = (
    "BeVietnamPro-Bold.ttf",
    "Nunito-Bold.ttf",
    "segoeuib.ttf",
    "arialbd.ttf",
    "tahomabd.ttf",
)
_FONT_CANDIDATES_REG = (
    "BeVietnamPro-SemiBold.ttf",
    "BeVietnamPro-Regular.ttf",
    "Nunito-SemiBold.ttf",
    "segoeui.ttf",
    "arial.ttf",
    "tahoma.ttf",
)


@lru_cache(maxsize=64)
def load_ui_font(size: int, *, bold: bool = True) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    """Nạp font không chân hỗ trợ đầy đủ dấu tiếng Việt (ưu tiên Be Vietnam Pro / Nunito / Segoe UI)."""
    win_fonts = Path(r"C:\Windows\Fonts")
    candidates = _FONT_CANDIDATES_BOLD if bold else _FONT_CANDIDATES_REG
    for fname in candidates:
        for base in (ASSETS_UI_DIR, win_fonts):
            fp = base / fname
            if fp.exists():
                try:
                    return ImageFont.truetype(str(fp), size=max(8, int(size)))
                except OSError:
                    continue
    return ImageFont.load_default()


def resize_3slice_horizontal(
    im: Image.Image,
    target_w: int,
    target_h: int,
    *,
    cap_frac: float = 0.24,
    cap_px: int | None = None,
) -> Image.Image:
    """Co giãn ngang kiểu 3-slice giữ nguyên 1:1 bo góc tròn hai đầu (kể cả khi thu nhỏ lẫn kéo rộng)."""
    target_w = max(8, int(target_w))
    target_h = max(8, int(target_h))
    src_w, src_h = im.size
    if src_h <= 0 or src_w <= 0:
        return im.resize((target_w, target_h), Image.Resampling.LANCZOS)

    # Đưa ảnh về đúng chiều cao đích theo tỉ lệ gốc 1:1 trước khi tách 2 đầu bo tròn
    scale = target_h / float(src_h)
    scaled_w = max(6, int(round(src_w * scale)))
    scaled = im.resize((scaled_w, target_h), Image.Resampling.LANCZOS)

    if target_w == scaled_w:
        return scaled

    raw_cap = int(cap_px) if cap_px is not None else int(round(scaled_w * cap_frac))
    max_cap = min(scaled_w // 2 - 1, target_w // 2 - 1)
    if max_cap < 2:
        return im.resize((target_w, target_h), Image.Resampling.LANCZOS)

    cap = max(2, min(raw_cap, max_cap))
    left = scaled.crop((0, 0, cap, target_h))
    right = scaled.crop((scaled_w - cap, 0, scaled_w, target_h))
    mid_src = scaled.crop((cap, 0, scaled_w - cap, target_h))
    mid_w = max(1, target_w - 2 * cap)
    mid = mid_src.resize((mid_w, target_h), Image.Resampling.LANCZOS)

    out = Image.new("RGBA", (target_w, target_h), (0, 0, 0, 0))
    out.paste(left, (0, 0))
    out.paste(mid, (cap, 0))
    out.paste(right, (cap + mid_w, 0))
    return out


def _draw_fallback_pill(w: int, h: int, color_hex: str) -> Image.Image:
    im = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    draw = ImageDraw.Draw(im)
    r = max(10, h // 3)
    draw.rounded_rectangle([2, 2, w - 3, h - 3], radius=r, fill=color_hex, outline=(255, 255, 255, 190), width=2)
    return im


def _draw_star_badge(size: int) -> Image.Image:
    """Vẽ ngôi sao 3D vàng thân thiện đứng cạnh chữ 'Xin chào' giống mockup."""
    ss = size * 2
    im = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    draw = ImageDraw.Draw(im)
    import math

    cx, cy = ss / 2, ss / 2
    outer_r = ss * 0.44
    inner_r = ss * 0.21
    pts: list[tuple[float, float]] = []
    for i in range(10):
        ang = math.radians(-90 + i * 36)
        rad = outer_r if i % 2 == 0 else inner_r
        pts.append((cx + rad * math.cos(ang), cy + rad * math.sin(ang)))
    # Viền xanh navy đậm
    draw.polygon(pts, fill=(255, 214, 70, 255), outline=(22, 46, 82, 255))
    # Lớp viền dày hơn một chút cho cảm giác cartoon 3D
    for dx, dy in ((-2, 0), (2, 0), (0, -2), (0, 2)):
        shifted = [(x + dx, y + dy) for x, y in pts]
        draw.polygon(shifted, fill=(22, 46, 82, 255))
    draw.polygon(pts, fill=(255, 214, 70, 255))
    # Chấm mắt cười nhỏ đáng yêu
    er = max(2, ss // 18)
    draw.ellipse([cx - ss * 0.10 - er, cy - er, cx - ss * 0.10 + er, cy + er], fill=(30, 41, 59, 255))
    draw.ellipse([cx + ss * 0.10 - er, cy - er, cx + ss * 0.10 + er, cy + er], fill=(30, 41, 59, 255))
    return im.resize((size, size), Image.Resampling.LANCZOS)


class UiAssetPack:
    """Kho nạp & cache toàn bộ tài nguyên PNG trong `agent/os_tray/assets/ui/`."""

    def __init__(self, assets_dir: Path = ASSETS_UI_DIR) -> None:
        self.assets_dir = Path(assets_dir)
        self._raw_cache: dict[str, Image.Image] = {}
        self._pb_layer_cache: dict[tuple[int, int], tuple[Image.Image, Image.Image, Image.Image | None]] = {}

    def get(self, name: str) -> Image.Image | None:
        """Trả về ảnh RGBA theo tên không cần đuôi `.png`, hoặc `None` nếu chưa có tệp."""
        if name in self._raw_cache:
            return self._raw_cache[name]
        fp = self.assets_dir / f"{name}.png"
        if not fp.exists():
            return None
        with Image.open(fp) as loaded:
            im = loaded.convert("RGBA")
        self._raw_cache[name] = im
        return im

    def get_icon(self, name: str, size: int) -> Image.Image | None:
        """Lấy icon theo kích thước vuông giữ đúng tỉ lệ gốc (`LANCZOS`)."""
        im = self.get(name)
        if im is None:
            return None
        w, h = im.size
        scale = min(size / float(w), size / float(h))
        nw = max(1, int(round(w * scale)))
        nh = max(1, int(round(h * scale)))
        resized = im.resize((nw, nh), Image.Resampling.LANCZOS)
        canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        canvas.alpha_composite(resized, ((size - nw) // 2, (size - nh) // 2))
        return canvas

    def render_backdrop(
        self,
        width: int,
        height: int,
        *,
        sidebar_x: int = 16,
        sidebar_y: int = 16,
        sidebar_w: int = 248,
        logo_w: int = 188,
        scale: float = 1.0,
    ) -> Image.Image:
        """Dựng nền thế giới 3D + Sidebar kính mờ Frosted Navy + Logo 3D OGK góc trên phải."""
        s = max(0.5, float(scale))

        def px(v: float) -> int:
            return max(1, int(round(v * s)))

        bg_src = self.get("background")
        if bg_src is not None:
            # Cover-crop giữ đúng tỉ lệ 16:9 không méo ảnh nền
            bw, bh = bg_src.size
            cover = max(width / float(bw), height / float(bh))
            sw, sh = int(round(bw * cover)), int(round(bh * cover))
            resized = bg_src.resize((sw, sh), Image.Resampling.LANCZOS)
            ox = max(0, (sw - width) // 2)
            oy = max(0, (sh - height) // 2)
            canvas = resized.crop((ox, oy, ox + width, oy + height)).convert("RGBA")
        else:
            canvas = Image.new("RGBA", (width, height), (20, 62, 118, 255))

        # --- Sidebar kính mờ Frosted Navy (#0E243D ~82% + Gaussian Blur + viền sáng mảnh) ---
        sx0, sy0 = sidebar_x, sidebar_y
        sx1, sy1 = sidebar_x + sidebar_w, height - sidebar_y
        sw_box, sh_box = sx1 - sx0, sy1 - sy0
        radius = px(22)

        # Bóng đổ mềm phía sau sidebar
        shadow = Image.new("RGBA", (width, height), (0, 0, 0, 0))
        sdraw = ImageDraw.Draw(shadow)
        sdraw.rounded_rectangle(
            [sx0 + px(2), sy0 + px(6), sx1 + px(6), sy1 + px(8)],
            radius=radius,
            fill=(4, 12, 26, 130),
        )
        shadow = shadow.filter(ImageFilter.GaussianBlur(radius=max(4, px(10))))
        canvas = Image.alpha_composite(canvas, shadow)

        # Lớp kính mờ thật từ ảnh nền phía dưới sidebar
        under_crop = canvas.crop((sx0, sy0, sx1, sy1)).filter(ImageFilter.GaussianBlur(radius=max(4, px(12))))
        tint = Image.new("RGBA", (sw_box, sh_box), (14, 36, 61, 206))  # #0E243D @ ~81%
        frosted = Image.alpha_composite(under_crop, tint)
        mask = Image.new("L", (sw_box, sh_box), 0)
        ImageDraw.Draw(mask).rounded_rectangle([0, 0, sw_box - 1, sh_box - 1], radius=radius, fill=255)
        sidebar_layer = Image.new("RGBA", (sw_box, sh_box), (0, 0, 0, 0))
        sidebar_layer.paste(frosted, (0, 0), mask)
        # Viền sáng mảnh rgba(255,255,255,0.20)
        ImageDraw.Draw(sidebar_layer).rounded_rectangle(
            [1, 1, sw_box - 2, sh_box - 2],
            radius=max(4, radius - 1),
            outline=(255, 255, 255, 58),
            width=max(1, px(1.6)),
        )
        canvas.alpha_composite(sidebar_layer, (sx0, sy0))

        # --- Thẻ hồ sơ bé phía trên sidebar ---
        px0, py0 = sx0 + px(14), sy0 + px(16)
        pw, ph = sidebar_w - px(28), px(72)
        prof = Image.new("RGBA", (pw, ph), (0, 0, 0, 0))
        pdraw = ImageDraw.Draw(prof)
        pdraw.rounded_rectangle(
            [0, 0, pw - 1, ph - 1],
            radius=px(16),
            fill=(255, 255, 255, 28),
            outline=(255, 255, 255, 64),
            width=max(1, px(1)),
        )
        avatar = self.get("avatar_child")
        if avatar is not None:
            av_sz = px(52)
            av = avatar.resize((av_sz, av_sz), Image.Resampling.LANCZOS)
            prof.alpha_composite(av, (px(10), (ph - av_sz) // 2))
        canvas.alpha_composite(prof, (px0, py0))

        # --- Logo 3D OGK ĐỒNG HÀNH ở góc trên bên phải ---
        logo = self.get("logo_ogk")
        if logo is not None:
            lw, lh = logo.size
            lh_new = max(1, int(round(lh * (logo_w / float(lw)))))
            logo_scaled = logo.resize((logo_w, lh_new), Image.Resampling.LANCZOS)
            canvas.alpha_composite(logo_scaled, (width - logo_w - px(24), px(10)))

        return canvas

    def render_greeting_banner(self, child_name: str, *, max_width: int = 520, scale: float = 1.0) -> Image.Image:
        """Dựng lời chào 2 dòng 'Xin chào ⭐' + '<Tên bé>!' với viền tối & đổ bóng nổi bật trên nền trời."""
        s = max(0.5, float(scale))
        out_w = max(80, int(round(max_width * s)))
        out_h = max(40, int(round(108 * s)))
        ss = 2  # Siêu lấy mẫu 2x cho chữ cực mịn
        w, h = out_w * ss, out_h * ss
        im = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        draw = ImageDraw.Draw(im)

        font_line1 = load_ui_font(int(round(28 * s * ss)), bold=True)
        font_line2 = load_ui_font(int(round(31 * s * ss)), bold=True)
        stroke_w = max(2, int(round(3 * s * ss)))
        sh_dy = max(2, int(round(4 * s * ss)))

        def draw_stroked(xy: tuple[int, int], text: str, font: Any, fill: tuple[int, int, int, int]) -> None:
            x, y = xy
            draw.text((x, y + sh_dy), text, font=font, fill=(8, 22, 46, 165))
            draw.text(
                (x, y),
                text,
                font=font,
                fill=fill,
                stroke_width=stroke_w,
                stroke_fill=(15, 35, 66, 245),
            )

        pad_x = max(4, int(round(6 * s * ss)))
        pad_y = max(2, int(round(4 * s * ss)))
        line1 = "Xin chào"
        draw_stroked((pad_x, pad_y), line1, font_line1, (255, 255, 255, 255))
        bbox1 = draw.textbbox((pad_x, pad_y), line1, font=font_line1, stroke_width=stroke_w)
        star = _draw_star_badge(max(16, int(round(32 * s * ss))))
        im.alpha_composite(star, (int(bbox1[2]) + int(round(10 * s * ss)), int(round(6 * s * ss))))

        line2 = f"{child_name}!"
        draw_stroked((pad_x, int(round(44 * s * ss))), line2, font_line2, (255, 224, 102, 255))
        return im.resize((out_w, out_h), Image.Resampling.LANCZOS)

    def render_white_card(
        self,
        width: int,
        height: int,
        *,
        radius: int = 22,
        fill: tuple[int, int, int, int] = (255, 255, 255, 246),
        border: tuple[int, int, int, int] = (255, 255, 255, 255),
        shadow_pad: int = 16,
    ) -> Image.Image:
        """Dựng thẻ bo góc trắng có đổ bóng mềm mượt mà (trả kích thước `width + 2*pad` x `height + 2*pad`)."""
        tw, th = width + 2 * shadow_pad, height + 2 * shadow_pad
        canvas = Image.new("RGBA", (tw, th), (0, 0, 0, 0))

        sh = Image.new("RGBA", (tw, th), (0, 0, 0, 0))
        ImageDraw.Draw(sh).rounded_rectangle(
            [shadow_pad, shadow_pad + 6, shadow_pad + width - 1, shadow_pad + height + 5],
            radius=radius,
            fill=(10, 28, 56, 82),
        )
        sh = sh.filter(ImageFilter.GaussianBlur(radius=9))
        canvas = Image.alpha_composite(canvas, sh)

        card = Image.new("RGBA", (tw, th), (0, 0, 0, 0))
        ImageDraw.Draw(card).rounded_rectangle(
            [shadow_pad, shadow_pad, shadow_pad + width - 1, shadow_pad + height - 1],
            radius=radius,
            fill=fill,
            outline=border,
            width=2,
        )
        return Image.alpha_composite(canvas, card)

    def _get_progress_layers_2x(
        self,
        width_2x: int,
        bar_h_2x: int,
    ) -> tuple[Image.Image, Image.Image, Image.Image | None]:
        """Tạo & cache sẵn 3 lớp thanh tiến trình ở độ phân giải 2x (3-slice giữ tròn đầu + bảo toàn halftone)."""
        key = (width_2x, bar_h_2x)
        cached = self._pb_layer_cache.get(key)
        if cached is not None:
            return cached

        # 1) Rãnh nền pb_track (3-slice giữ nguyên 2 đầu bán nguyệt 1:1)
        track_src = self.get("pb_track") or self.get("progress_track")
        if track_src is not None:
            track_cap = max(bar_h_2x // 2 + 2, int(round(bar_h_2x * 0.75)))
            track_full = resize_3slice_horizontal(track_src, width_2x, bar_h_2x, cap_px=track_cap)
        else:
            track_full = _draw_fallback_pill(width_2x, bar_h_2x, "#CBD5E1")

        # 2) Thanh nạp pb_fill 100% dựng bằng 3-slice ngang (bảo toàn trọn vẹn bo tròn + chấm halftone 2 đầu)
        fill_src = self.get("pb_fill") or self.get("progress_fill")
        if fill_src is not None:
            # Vùng đầu tròn + chấm halftone ở 2 đầu pb_fill chiếm ~2.45 * chiều cao thanh; chỉ kéo phần giữa mịn
            fill_cap = int(round(bar_h_2x * 2.45))
            fill_full = resize_3slice_horizontal(fill_src, width_2x, bar_h_2x, cap_px=fill_cap)
        else:
            fill_full = _draw_fallback_pill(width_2x, bar_h_2x, PALETTE["primary"])

        # 3) Nút trượt pb_thumb giữ đúng tỷ lệ gốc (aspect ratio), cao bằng 1.55x chiều cao thanh
        thumb_src = self.get("pb_thumb") or self.get("progress_thumb")
        thumb_scaled: Image.Image | None = None
        if thumb_src is not None and thumb_src.height > 0:
            th_h = max(16, int(round(bar_h_2x * 1.55)))
            th_w = max(10, int(round(thumb_src.width * (th_h / float(thumb_src.height)))))
            thumb_scaled = thumb_src.resize((th_w, th_h), Image.Resampling.LANCZOS)

        layers = (track_full, fill_full, thumb_scaled)
        self._pb_layer_cache[key] = layers
        return layers

    def render_progress_bar(
        self,
        width: int,
        height: int = 26,
        ratio: float = 1.0,
        *,
        total_height: int | None = None,
    ) -> Image.Image:
        """Dựng thanh tiến trình 3 lớp (`pb_track` + CROP `pb_fill` + `pb_thumb`), tuyệt đối không stretch `pb_fill` theo `%`.

        - Lớp 1 (`pb_track`): 3-slice ngang giữ nguyên bo tròn hai đầu, căn giữa dọc trong `total_height`.
        - Lớp 2 (`pb_fill`): dùng `fill_full` đã cache (3-slice ngang) rồi **CROP** `(0, 0, fill_w, H_bar)` theo `%`.
        - Lớp 3 (`pb_thumb`): giữ nguyên tỷ lệ gốc (`thumb_h = 1.55 * H_bar`), đặt tâm tại `clamp(fill_w, tw/2, W - tw/2)`.
        - Render siêu lấy mẫu `2x` rồi thu `LANCZOS` cho sắc nét trên màn hình HiDPI.
        """
        clamped = max(0.0, min(1.0, float(ratio)))
        h_bar = max(14, int(height))
        h_total = max(int(round(h_bar * 1.72)), int(total_height) if total_height is not None else int(round(h_bar * 1.72)))

        ss = 2
        w_ss = max(24, int(width)) * ss
        hb_ss = h_bar * ss
        ht_ss = h_total * ss
        y_bar = (ht_ss - hb_ss) // 2

        track_full, fill_full, thumb_scaled = self._get_progress_layers_2x(w_ss, hb_ss)
        canvas = Image.new("RGBA", (w_ss, ht_ss), (0, 0, 0, 0))

        # Lớp 1: Rãnh nền xám xanh mịn
        canvas.alpha_composite(track_full, (0, y_bar))

        # Lớp 2: Cắt ngang (CROP) thanh nạp xanh dương theo % (KHÔNG resize theo %)
        fill_w = int(round(w_ss * clamped))
        if clamped > 0.01 and fill_w > 0:
            cropped_fill = fill_full.crop((0, 0, fill_w, hb_ss))
            # Giữ sạch bo tròn đầu trái (đã có sẵn từ x=0) và tránh thò góc vuông ngoài rãnh ở đầu phải
            track_alpha = track_full.getchannel("A").crop((0, 0, fill_w, hb_ss))
            fill_alpha = cropped_fill.getchannel("A")
            # Kết hợp alpha: min(fill_alpha, track_alpha) để thanh nạp không bao giờ vượt ra ngoài mép cong của rãnh
            from PIL import ImageChops

            safe_alpha = ImageChops.darker(fill_alpha, track_alpha)
            cropped_fill.putalpha(safe_alpha)
            canvas.alpha_composite(cropped_fill, (0, y_bar))

        # Lớp 3: Nút trượt phát sáng đè lên trên cùng
        if thumb_scaled is not None:
            tw, th = thumb_scaled.size
            x_center = max(tw // 2, min(w_ss - tw // 2, fill_w if clamped > 0.01 else tw // 2))
            y_center = ht_ss // 2
            canvas.alpha_composite(thumb_scaled, (x_center - tw // 2, y_center - th // 2))

        return canvas.resize((max(24, int(width)), h_total), Image.Resampling.LANCZOS)

    @staticmethod
    def ribbon_top_pad(height: int) -> int:
        """Khoảng bù phía trên của nút khi gắn ruy-băng cam 'Báo lỗi' (để thẳng hàng với nút cạnh bên)."""
        return max(12, int(round(height * 0.25)))

    def render_glossy_button(
        self,
        style: str,
        width: int,
        height: int,
        text: str,
        *,
        icon_name: str | None = None,
        icon_size: int | None = None,
        font_size: int = 16,
        state: str = "normal",
        ribbon_text: str | None = None,
    ) -> Image.Image:
        """Dựng nút 2.5D bóng bẩy phủ chữ động tiếng Việt + icon + (tùy chọn) ruy-băng cam 'Báo lỗi'.

        Args:
            style: `"blue"` | `"orange"` | `"teal"` | `"red"` | `"tab_active"` | `"pill_navy"`.
            width: Chiều rộng phần thân nút (px).
            height: Chiều cao phần thân nút (px).
            text: Nhãn tiếng Việt phủ động.
            icon_name: Tên icon trong `assets/ui/` (vd `"icon_clock_plus"`).
            icon_size: Kích thước icon (px).
            font_size: Cỡ chữ (px).
            state: `"normal"` | `"hover"` | `"pressed"`.
            ribbon_text: Nếu có (vd `"Báo lỗi"`), gắn thêm ruy-băng cam ở góc trên bên trái nút.
        """
        sprite_map = {
            "blue": ("btn_blue", PALETTE["primary"]),
            "orange": ("btn_orange", PALETTE["warning"]),
            "teal": ("btn_teal", PALETTE["teal"]),
            "red": ("btn_red", PALETTE["danger"]),
            "tab_active": ("tab_active", PALETTE["primary_light"]),
            "pill_navy": ("pill_navy", PALETTE["navy_sidebar"]),
        }
        sprite_name, fallback_hex = sprite_map.get(style, ("btn_blue", PALETTE["primary"]))
        src = self.get(sprite_name)
        btn_bg = resize_3slice_horizontal(src, width, height, cap_frac=0.22) if src is not None else _draw_fallback_pill(width, height, fallback_hex)

        if state == "hover":
            rgb = ImageEnhance.Brightness(btn_bg.convert("RGB")).enhance(1.09)
            btn_bg = Image.merge("RGBA", (*rgb.split(), btn_bg.getchannel("A")))
        elif state == "pressed":
            rgb = ImageEnhance.Brightness(btn_bg.convert("RGB")).enhance(0.92)
            btn_bg = Image.merge("RGBA", (*rgb.split(), btn_bg.getchannel("A")))

        # Dựng chữ + icon ở độ phân giải 2x rồi thu nhỏ cho sắc nét
        ss = 2
        overlay = Image.new("RGBA", (width * ss, height * ss), (0, 0, 0, 0))
        odraw = ImageDraw.Draw(overlay)
        font = load_ui_font(font_size * ss, bold=True)
        tb = odraw.textbbox((0, 0), text, font=font)
        tw, th = tb[2] - tb[0], tb[3] - tb[1]

        ic_px = (icon_size or max(20, int(height * 0.46))) * ss
        icon_im = self.get_icon(icon_name, ic_px) if icon_name else None
        gap = max(6 * ss, int(round(height * 0.14)) * ss) if icon_im is not None else 0
        total_w = (ic_px if icon_im is not None else 0) + gap + tw
        # Dịch nhẹ sang phải nếu có ruy-băng góc trái để ruy-băng không đè lên icon
        ribbon_nudge = int(round(height * 0.10)) * ss if ribbon_text else 0
        start_x = max(12 * ss, (width * ss - total_w) // 2 + ribbon_nudge)
        y_shift = (2 * ss if state == "pressed" else -1 * ss) + (int(round(height * 0.04)) * ss if ribbon_text else 0)

        if icon_im is not None:
            iy = (height * ss - ic_px) // 2 + y_shift
            overlay.alpha_composite(icon_im, (start_x, iy))
            tx = start_x + ic_px + gap
        else:
            tx = start_x

        ty = (height * ss - th) // 2 - tb[1] + y_shift
        # Bóng đổ chữ tạo độ tương phản cao trên nền sáng bóng
        odraw.text((tx, ty + 2 * ss), text, font=font, fill=(10, 24, 44, 150))
        odraw.text((tx, ty), text, font=font, fill=(255, 255, 255, 255))

        composed = Image.alpha_composite(btn_bg, overlay.resize((width, height), Image.Resampling.LANCZOS))

        if not ribbon_text:
            return composed

        # Gắn ruy-băng cam 'Báo lỗi' lệch nhẹ góc trên bên trái nút (tỉ lệ theo chiều cao HiDPI)
        top_pad = self.ribbon_top_pad(height)
        left_pad = max(6, int(round(height * 0.12)))
        out = Image.new("RGBA", (width + left_pad, height + top_pad), (0, 0, 0, 0))
        out.alpha_composite(composed, (left_pad, top_pad))

        rib_src = self.get("badge_ribbon")
        rh = max(28, int(round(height * 0.62)))
        rw = max(56, int(round(rh * 1.96)))
        if rib_src is not None:
            rib = rib_src.resize((rw, rh), Image.Resampling.LANCZOS)
        else:
            rib = _draw_fallback_pill(rw, rh, PALETTE["warning_dark"])

        # Phủ chữ nghiêng khớp theo góc nghiêng nhẹ của dải ruy-băng (~9 độ)
        r_txt_layer = Image.new("RGBA", (rw * 2, rh * 2), (0, 0, 0, 0))
        rdraw = ImageDraw.Draw(r_txt_layer)
        rfont = load_ui_font(max(16, int(round(rh * 0.50))), bold=True)
        rtb = rdraw.textbbox((0, 0), ribbon_text, font=rfont)
        rtw, rth = rtb[2] - rtb[0], rtb[3] - rtb[1]
        rtx = (rw * 2 - rtw) // 2
        rty = (rh * 2 - rth) // 2 - rtb[1] - max(2, int(round(rh * 0.08)))
        rdraw.text((rtx, rty + 2), ribbon_text, font=rfont, fill=(120, 45, 0, 175))
        rdraw.text((rtx, rty), ribbon_text, font=rfont, fill=(255, 255, 255, 255))
        r_txt_rot = r_txt_layer.rotate(9, resample=Image.Resampling.BICUBIC, expand=False)
        rib = Image.alpha_composite(rib, r_txt_rot.resize((rw, rh), Image.Resampling.LANCZOS))

        out.alpha_composite(rib, (0, 0))
        return out

    def render_sidebar_nav_button(
        self,
        width: int,
        height: int,
        text: str,
        *,
        icon_name: str,
        active: bool = False,
        hovered: bool = False,
    ) -> Image.Image:
        """Dựng mục điều hướng 3 tab trên Sidebar (tab chọn dùng `tab_active.png` phát sáng xanh cyan)."""
        sc = height / 48.0
        if active:
            src = self.get("tab_active")
            bg = resize_3slice_horizontal(src, width, height, cap_frac=0.22) if src is not None else _draw_fallback_pill(width, height, PALETTE["primary_light"])
            text_color = (255, 255, 255, 255)
        else:
            bg = Image.new("RGBA", (width, height), (0, 0, 0, 0))
            if hovered:
                pad = max(3, int(round(4 * sc)))
                ImageDraw.Draw(bg).rounded_rectangle(
                    [pad, pad, width - pad - 1, height - pad - 1],
                    radius=max(8, (height - 2 * pad) // 2),
                    fill=(255, 255, 255, 34),
                    outline=(255, 255, 255, 72),
                    width=max(1, int(round(sc))),
                )
            text_color = (232, 242, 255, 245)

        ss = 2
        ov = Image.new("RGBA", (width * ss, height * ss), (0, 0, 0, 0))
        odraw = ImageDraw.Draw(ov)
        ic_sz = max(16, int(round(24 * sc))) * ss
        icon_im = self.get_icon(icon_name, ic_sz)
        if icon_im is not None:
            ov.alpha_composite(icon_im, (int(round(14 * sc)) * ss, (height * ss - ic_sz) // 2))

        font = load_ui_font(max(14, int(round(13 * sc * ss))), bold=active)
        tb = odraw.textbbox((0, 0), text, font=font)
        th = tb[3] - tb[1]
        tx = int(round(45 * sc)) * ss
        ty = (height * ss - th) // 2 - tb[1]
        if active:
            odraw.text((tx, ty + max(2, int(round(2 * sc * ss)))), text, font=font, fill=(6, 48, 86, 155))
        odraw.text((tx, ty), text, font=font, fill=text_color)

        return Image.alpha_composite(bg, ov.resize((width, height), Image.Resampling.LANCZOS))

    def render_gaming_chip(self, text: str, *, max_width: int = 440, height: int = 38) -> Image.Image:
        """Dựng viên thuốc xanh nhạt bo tròn + icon tay cầm chơi game `[2,0]`."""
        sc = height / 38.0
        ss = 2
        font = load_ui_font(max(14, int(round(13 * sc * ss))), bold=True)
        tmp_draw = ImageDraw.Draw(Image.new("RGBA", (10, 10)))
        tb = tmp_draw.textbbox((0, 0), text, font=font)
        tw, th = tb[2] - tb[0], tb[3] - tb[1]

        ic_sz = max(16, int(round(24 * sc))) * ss
        pad_l = int(round(14 * sc)) * ss
        gap = int(round(9 * sc)) * ss
        pad_r = int(round(20 * sc)) * ss
        chip_w = min(max_width * ss, pad_l + ic_sz + gap + tw + pad_r)
        chip_h = height * ss
        im = Image.new("RGBA", (chip_w, chip_h), (0, 0, 0, 0))
        draw = ImageDraw.Draw(im)
        draw.rounded_rectangle(
            [0, 0, chip_w - 1, chip_h - 1],
            radius=chip_h // 2,
            fill=(230, 243, 255, 255),
            outline=(191, 219, 254, 255),
            width=max(2, int(round(2 * sc))),
        )
        icon_im = self.get_icon("icon_gamepad", ic_sz)
        if icon_im is not None:
            im.alpha_composite(icon_im, (pad_l, (chip_h - ic_sz) // 2))
        tx = pad_l + ic_sz + gap
        ty = (chip_h - th) // 2 - tb[1]
        draw.text((tx, ty), text, font=font, fill=(30, 58, 95, 255))
        return im.resize((max(40, chip_w // ss), height), Image.Resampling.LANCZOS)

    # ------------------------------------------------------------------
    # Bộ dựng đồ họa 2.5D cho Popup "Xin thêm giờ" & "Báo chặn nhầm"
    # ------------------------------------------------------------------

    @staticmethod
    def _vertical_gradient(
        width: int,
        height: int,
        top_rgb: tuple[int, int, int],
        bot_rgb: tuple[int, int, int],
    ) -> Image.Image:
        """Tạo dải chuyển màu dọc mượt mà tốc độ cao bằng cột 1px kéo ngang."""
        col = Image.new("RGBA", (1, max(1, height)))
        cpx = col.load()
        denom = max(1, height - 1)
        for y in range(height):
            t = y / float(denom)
            r = int(round(top_rgb[0] + (bot_rgb[0] - top_rgb[0]) * t))
            g = int(round(top_rgb[1] + (bot_rgb[1] - top_rgb[1]) * t))
            b = int(round(top_rgb[2] + (bot_rgb[2] - top_rgb[2]) * t))
            cpx[0, y] = (r, g, b, 255)
        return col.resize((max(1, width), max(1, height)), Image.Resampling.BILINEAR)

    def render_popup_header_bar(
        self,
        style: str,
        width: int,
        height: int,
        title: str,
        *,
        icon_name: str | None = None,
        font_size: int = 16,
    ) -> Image.Image:
        """Dựng thanh tiêu đề 2.5D bóng bẩy ở đỉnh popup (tông xanh dương hoặc cam)."""
        ss = 2
        w, h = max(80, int(width)) * ss, max(36, int(height)) * ss
        if style == "orange":
            top_rgb, bot_rgb, rim_rgba = (255, 174, 48), (235, 118, 12), (186, 78, 0, 255)
        else:
            top_rgb, bot_rgb, rim_rgba = (64, 184, 255), (22, 122, 232), (14, 86, 178, 255)

        im = self._vertical_gradient(w, h, top_rgb, bot_rgb)
        # Vệt ánh bóng phía trên tạo cảm giác nhựa bóng 2.5D
        gloss = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        gdraw = ImageDraw.Draw(gloss)
        gdraw.rectangle([0, 0, w, int(h * 0.44)], fill=(255, 255, 255, 42))
        # Hai vệt chéo bóng nhẹ đồng bộ nút 2.5D
        gdraw.polygon([(int(w * 0.56), 0), (int(w * 0.64), 0), (int(w * 0.54), h), (int(w * 0.46), h)], fill=(255, 255, 255, 24))
        gdraw.polygon([(int(w * 0.67), 0), (int(w * 0.70), 0), (int(w * 0.60), h), (int(w * 0.57), h)], fill=(255, 255, 255, 18))
        # Viền sáng trên và đường gờ đậm chân thanh header
        gdraw.rectangle([0, 0, w, max(2, ss)], fill=(255, 255, 255, 130))
        gdraw.rectangle([0, h - 3 * ss, w, h], fill=rim_rgba)
        im = Image.alpha_composite(im, gloss)

        draw = ImageDraw.Draw(im)
        ic_sz = max(24, int(height * 0.56)) * ss
        tx = 18 * ss
        if icon_name:
            icon_im = self.get_icon(icon_name, ic_sz)
            if icon_im is not None:
                im.alpha_composite(icon_im, (16 * ss, (h - ic_sz) // 2))
                tx = 16 * ss + ic_sz + 10 * ss

        font = load_ui_font(font_size * ss, bold=True)
        tb = draw.textbbox((0, 0), title, font=font)
        th = tb[3] - tb[1]
        ty = (h - th) // 2 - tb[1] - ss
        draw.text((tx, ty + 2 * ss), title, font=font, fill=(10, 28, 56, 130))
        draw.text((tx, ty), title, font=font, fill=(255, 255, 255, 255))
        return im.resize((width, height), Image.Resampling.LANCZOS)

    def render_pill_segment_bar(
        self,
        style: str,
        width: int,
        height: int,
        options: list[tuple[str, str | None]],
        selected_index: int,
        *,
        hover_index: int | None = None,
        font_size: int = 14,
    ) -> Image.Image:
        """Dựng cụm nút Pill 2.5D bóng bẩy thay thế `CTkSegmentedButton` xám mặc định.

        Args:
            style: `"blue"` (rãnh xanh băng + nút active xanh dương) hoặc `"orange"` (rãnh kem cam + nút active cam).
            width: Chiều rộng toàn cụm (px).
            height: Chiều cao toàn cụm (px).
            options: Danh sách `(nhãn_hiển_thị, tên_icon_tùy_chọn)`.
            selected_index: Chỉ số mục đang được chọn.
            hover_index: Chỉ số mục đang di chuột (tùy chọn).
        """
        n = max(1, len(options))
        ss = 2
        w, h = max(120, int(width)) * ss, max(36, int(height)) * ss
        canvas = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        draw = ImageDraw.Draw(canvas)

        if style == "orange":
            track_fill = (252, 237, 218, 255)
            track_border = (240, 206, 168, 255)
            inner_sh = (224, 178, 128, 70)
            idle_txt = (122, 66, 18, 255)
            hover_fill = (255, 248, 238, 180)
            divider_rgba = (232, 196, 156, 190)
            active_sprite = "btn_orange"
            active_fallback = PALETTE["warning"]
        else:
            track_fill = (224, 239, 255, 255)
            track_border = (186, 216, 248, 255)
            inner_sh = (120, 165, 218, 75)
            idle_txt = (28, 58, 96, 255)
            hover_fill = (242, 249, 255, 190)
            divider_rgba = (182, 210, 240, 200)
            active_sprite = "btn_blue"
            active_fallback = PALETTE["primary"]

        # 1) Rãnh pill lõm nhẹ
        r_outer = h // 2
        draw.rounded_rectangle([1, 1, w - 2, h - 2], radius=r_outer, fill=track_fill, outline=track_border, width=2 * ss)
        # Bóng trong nhẹ phía trên lòng rãnh
        draw.rounded_rectangle([3 * ss, 3 * ss, w - 3 * ss, h - 3 * ss], radius=max(4, r_outer - 3 * ss), outline=inner_sh, width=ss)

        # 2) Vạch ngăn mờ giữa các mục chưa chọn
        pad = 5 * ss
        slot_w = (w - 2 * pad) / float(n)
        for idx in range(1, n):
            if idx != selected_index and (idx - 1) != selected_index:
                dx = int(round(pad + idx * slot_w))
                draw.line([(dx, int(h * 0.28)), (dx, int(h * 0.72))], fill=divider_rgba, width=ss)

        # 3) Hiệu ứng hover trên mục chưa chọn
        if hover_index is not None and 0 <= hover_index < n and hover_index != selected_index:
            hx0 = int(round(pad + hover_index * slot_w)) + 2 * ss
            hx1 = int(round(pad + (hover_index + 1) * slot_w)) - 2 * ss
            draw.rounded_rectangle([hx0, pad, hx1, h - pad], radius=(h - 2 * pad) // 2, fill=hover_fill)

        # 4) Vẽ nút active dạng viên thuốc 2.5D bóng bẩy bo tròn liền mạch 2 đầu (khớp hoàn hảo lòng rãnh pill)
        sel = max(0, min(n - 1, int(selected_index)))
        ax0 = int(round(pad + sel * slot_w))
        ax1 = int(round(pad + (sel + 1) * slot_w))
        aw = max(16, ax1 - ax0)
        ah = max(16, h - 2 * pad)

        if style == "orange":
            p_top, p_bot = (255, 180, 56), (235, 118, 12)
            p_rim = (194, 84, 0, 255)
            p_sh = (150, 68, 0, 78)
        else:
            p_top, p_bot = (72, 192, 255), (22, 122, 236)
            p_rim = (14, 88, 186, 255)
            p_sh = (15, 55, 120, 78)

        pill_grad = self._vertical_gradient(aw, ah, p_top, p_bot)
        pgloss = Image.new("RGBA", (aw, ah), (0, 0, 0, 0))
        pgdraw = ImageDraw.Draw(pgloss)
        pgdraw.rectangle([0, 0, aw, int(ah * 0.45)], fill=(255, 255, 255, 48))
        pgdraw.polygon([(int(aw * 0.48), 0), (int(aw * 0.62), 0), (int(aw * 0.48), ah), (int(aw * 0.34), ah)], fill=(255, 255, 255, 28))
        pgdraw.polygon([(int(aw * 0.66), 0), (int(aw * 0.72), 0), (int(aw * 0.58), ah), (int(aw * 0.52), ah)], fill=(255, 255, 255, 20))
        pill_grad = Image.alpha_composite(pill_grad, pgloss)

        pmask = Image.new("L", (aw, ah), 0)
        ImageDraw.Draw(pmask).rounded_rectangle([0, 0, aw - 1, ah - 1], radius=ah // 2, fill=255)
        pill_clipped = Image.new("RGBA", (aw, ah), (0, 0, 0, 0))
        pill_clipped.paste(pill_grad, (0, 0), pmask)
        pcdraw = ImageDraw.Draw(pill_clipped)
        # Viền sáng bên trong + viền đậm liền mạch bo tròn viên thuốc 2.5D
        pcdraw.rounded_rectangle([2 * ss, 2 * ss, aw - 2 * ss - 1, ah - 2 * ss - 1], radius=max(4, ah // 2 - 2 * ss), outline=(255, 255, 255, 115), width=ss)
        pcdraw.rounded_rectangle([ss // 2, ss // 2, aw - ss // 2 - 1, ah - ss // 2 - 1], radius=ah // 2, outline=p_rim, width=max(2, int(round(1.6 * ss))))

        # Bóng đổ mềm nhẹ dưới nút active
        sh_layer = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        ImageDraw.Draw(sh_layer).rounded_rectangle(
            [ax0 + ss, pad + 3 * ss, ax1 - ss, h - pad + 2 * ss],
            radius=ah // 2,
            fill=p_sh,
        )
        sh_layer = sh_layer.filter(ImageFilter.GaussianBlur(radius=3 * ss))
        canvas = Image.alpha_composite(canvas, sh_layer)
        canvas.alpha_composite(pill_clipped, (ax0, pad))

        # 5) Vẽ icon + nhãn chữ động ở độ phân giải 2x
        draw = ImageDraw.Draw(canvas)
        ic_sz = max(18, int(height * 0.48)) * ss
        for idx, (label, icon_name) in enumerate(options):
            is_act = idx == sel
            font = load_ui_font(font_size * ss, bold=is_act)
            tb = draw.textbbox((0, 0), label, font=font)
            tw, th = tb[2] - tb[0], tb[3] - tb[1]

            icon_im = self.get_icon(icon_name, ic_sz) if icon_name else None
            gap = (7 * ss) if icon_im is not None else 0
            total_w = (ic_sz if icon_im is not None else 0) + gap + tw
            cx = pad + (idx + 0.5) * slot_w
            start_x = int(round(cx - total_w / 2.0))

            if icon_im is not None:
                canvas.alpha_composite(icon_im, (start_x, (h - ic_sz) // 2))
                tx = start_x + ic_sz + gap
            else:
                tx = start_x
            ty = (h - th) // 2 - tb[1] - (ss if is_act else 0)
            if is_act:
                draw.text((tx, ty + 2 * ss), label, font=font, fill=(10, 26, 48, 130))
                draw.text((tx, ty), label, font=font, fill=(255, 255, 255, 255))
            else:
                draw.text((tx, ty), label, font=font, fill=idle_txt)

        return canvas.resize((width, height), Image.Resampling.LANCZOS)

    def render_radio_card(
        self,
        style: str,
        width: int,
        height: int,
        text: str,
        *,
        icon_name: str | None = None,
        selected: bool = False,
        hovered: bool = False,
        font_size: int = 13,
    ) -> Image.Image:
        """Dựng thẻ Radio Card 2.5D bấm trực tiếp (thay thế `CTkOptionMenu` mặc định của OS)."""
        ss = 2
        w, h = max(180, int(width)) * ss, max(40, int(height)) * ss
        pad = 4 * ss
        cw, ch = w - 2 * pad, h - 2 * pad
        radius = 14 * ss

        canvas = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        if style == "orange":
            act_top, act_bot = (255, 246, 224), (255, 228, 184)
            act_border = (245, 146, 22, 255)
            act_glow = (255, 152, 0, 68)
            act_txt = (84, 38, 0, 255)
            badge_top, badge_bot = (255, 174, 48), (236, 118, 12)
            hov_top, hov_bot, hov_border = (255, 251, 242), (255, 243, 224), (242, 198, 146, 255)
        else:
            act_top, act_bot = (232, 245, 255), (206, 232, 255)
            act_border = (30, 136, 255, 255)
            act_glow = (30, 136, 255, 64)
            act_txt = (14, 44, 84, 255)
            badge_top, badge_bot = (66, 186, 255), (24, 124, 236)
            hov_top, hov_bot, hov_border = (244, 250, 255), (232, 244, 255), (156, 200, 248, 255)

        # Bóng đổ / phát sáng mềm dưới thẻ
        sh = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        ImageDraw.Draw(sh).rounded_rectangle(
            [pad, pad + 2 * ss, pad + cw - 1, pad + ch + 2 * ss],
            radius=radius,
            fill=act_glow if selected else (15, 35, 65, 32),
        )
        sh = sh.filter(ImageFilter.GaussianBlur(radius=3 * ss))
        canvas = Image.alpha_composite(canvas, sh)

        # Nền thẻ chuyển sắc mềm
        if selected:
            grad = self._vertical_gradient(cw, ch, act_top, act_bot)
            border_rgba = act_border
            border_w = 2 * ss
            txt_rgba = act_txt
        elif hovered:
            grad = self._vertical_gradient(cw, ch, hov_top, hov_bot)
            border_rgba = hov_border
            border_w = max(2, int(round(1.5 * ss)))
            txt_rgba = (22, 42, 72, 255)
        else:
            grad = self._vertical_gradient(cw, ch, (255, 255, 255), (244, 248, 252))
            border_rgba = (203, 213, 225, 255)
            border_w = max(2, int(round(1.5 * ss)))
            txt_rgba = (30, 41, 59, 255)

        mask = Image.new("L", (cw, ch), 0)
        ImageDraw.Draw(mask).rounded_rectangle([0, 0, cw - 1, ch - 1], radius=radius, fill=255)
        card = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
        card.paste(grad, (0, 0), mask)
        cdraw = ImageDraw.Draw(card)
        cdraw.rounded_rectangle([1, 1, cw - 2, ch - 2], radius=radius - 1, outline=border_rgba, width=border_w)
        # Ánh bóng trắng mảnh ở mép trên thẻ
        cdraw.line([(radius, 3 * ss), (cw - radius, 3 * ss)], fill=(255, 255, 255, 165), width=ss)
        canvas.alpha_composite(card, (pad, pad))

        # Icon bên trái
        tx = pad + 16 * ss
        ic_sz = max(22, int(height * 0.56)) * ss
        if icon_name:
            icon_im = self.get_icon(icon_name, ic_sz)
            if icon_im is not None:
                canvas.alpha_composite(icon_im, (pad + 12 * ss, (h - ic_sz) // 2))
                tx = pad + 12 * ss + ic_sz + 10 * ss

        # Nút tròn Radio bên phải (tích trắng trên nền tròn bóng khi active, vòng rỗng khi chưa chọn)
        radio_d = max(18, int(height * 0.44)) * ss
        rx0 = pad + cw - 16 * ss - radio_d
        ry0 = (h - radio_d) // 2
        draw = ImageDraw.Draw(canvas)
        if selected:
            rgrad = self._vertical_gradient(radio_d, radio_d, badge_top, badge_bot)
            rmask = Image.new("L", (radio_d, radio_d), 0)
            ImageDraw.Draw(rmask).ellipse([0, 0, radio_d - 1, radio_d - 1], fill=255)
            rcirc = Image.new("RGBA", (radio_d, radio_d), (0, 0, 0, 0))
            rcirc.paste(rgrad, (0, 0), rmask)
            canvas.alpha_composite(rcirc, (rx0, ry0))
            # Dấu tích ✓ trắng sắc nét
            p1 = (rx0 + int(radio_d * 0.27), ry0 + int(radio_d * 0.52))
            p2 = (rx0 + int(radio_d * 0.44), ry0 + int(radio_d * 0.69))
            p3 = (rx0 + int(radio_d * 0.74), ry0 + int(radio_d * 0.34))
            draw.line([p1, p2, p3], fill=(255, 255, 255, 255), width=max(3, int(radio_d * 0.12)), joint="curve")
        else:
            draw.ellipse(
                [rx0, ry0, rx0 + radio_d - 1, ry0 + radio_d - 1],
                fill=(255, 255, 255, 255),
                outline=(148, 163, 184, 255),
                width=max(2, int(round(1.6 * ss))),
            )

        # Chữ lý do tiếng Việt (căn trái, tránh chạm vòng radio bên phải)
        font = load_ui_font(font_size * ss, bold=selected)
        tb = draw.textbbox((0, 0), text, font=font)
        th = tb[3] - tb[1]
        ty = (h - th) // 2 - tb[1]
        draw.text((tx, ty), text, font=font, fill=txt_rgba)

        return canvas.resize((width, height), Image.Resampling.LANCZOS)
