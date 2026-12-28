"""Giao diện Khay hệ thống minh bạch cho trẻ (`pystray` + `Pillow` + `CustomTkinter` — NT1–NT6, F3, F4).

Phiên bản nâng cấp giao diện phong cách **Casual 3D Game UI tươi sáng, bóng bẩy (glossy 2.5D)**
trên nền thế giới 3D + Sidebar kính mờ Frosted Navy, giữ nguyên 100% logic nghiệp vụ, hợp đồng IPC,
triết lý minh bạch NT1–NT6 và chế độ phát triển an toàn `OGK_DEV_MODE=1`:
- NT1: Biểu tượng khay hệ thống LUÔN hiển thị; thông báo khởi động thân thiện; màn hình cấp 1.
- NT2: Không thu thập/hiển thị URL đầy đủ, tiêu đề cửa sổ, nội dung tin nhắn, phím gõ hay ảnh màn hình.
- NT3: Nút "Xin thêm giờ (NT3)" và "Em nghĩ bị chặn nhầm (NT3)" (gắn ruy-băng "Báo lỗi") gửi lên phụ huynh.
- NT4: Mọi hành động chặn ứng dụng/web đều bật hộp thoại giải thích rõ lý do + người đặt luật.
- NT5: Tab "Hôm nay em đã dùng gì" hiển thị cùng số liệu với phụ huynh + Nhật ký thay đổi luật.
- NT6: Tổng đài Quốc gia Bảo vệ Trẻ em 111 (`tongdai111.vn`) luôn nổi bật và miễn chặn vĩnh viễn.
- F3 (Điểm cộng): Nhắc nghỉ mắt 20-20-20.
- F4 (Nên có): Hộp thoại gỡ cài đặt hợp pháp bằng mật khẩu phụ huynh (kèm nút Đỏ 2.5D).
- F5 (Chống stalkerware): Gửi nhịp tim `tray_visible=True` định kỳ; nếu không khởi tạo được icon khay
  hệ thống thì báo `tray_visible=False` ngay để Service tạm dừng cưỡng chế.

Chạy thử giao diện trực quan độc lập trên Windows (`OGK_DEV_MODE=1`):
    python -m agent.os_tray.tray_app --demo
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import queue
import threading
import time
from typing import Any

from PIL import Image, ImageDraw, ImageTk

from agent.os_tray.ipc_bridge import (
    AuditRecordView,
    IpcBridgeClient,
    IpcBridgeServer,
    PRIMARY_SCHOOL_PRIVACY_CARD,
)
from agent.os_tray.time_enforcer import TimeEnforcer
from agent.os_tray.ui_theme import PALETTE, UiAssetPack
from agent.shared.config import AgentConfig
from agent.shared.contracts import PolicyPayload, UrgentCommandType

logger = logging.getLogger(__name__)

# Giữ nguyên các hằng màu công khai để tương thích ngược
COLOR_TEAL = PALETTE["teal"]
COLOR_BLUE = PALETTE["primary"]
COLOR_AMBER = PALETTE["warning"]
COLOR_CORAL = PALETTE["danger"]
COLOR_BG_CARD = PALETTE["card_bg"]
COLOR_TEXT_DARK = PALETTE["text_dark"]
COLOR_TEXT_MUTED = PALETTE["text_muted"]

TAB_CLOCK = "Đồng hồ của em"
TAB_TODAY = "Hôm nay em đã dùng gì"
TAB_PRIVACY = "Minh bạch & An toàn"

EXTRA_TIME_REASONS: tuple[tuple[str, str], ...] = (
    ("finish_homework", "Em đang làm dở bài tập trên máy"),
    ("school_reference", "Em cần tra cứu tài liệu học tập"),
    ("creative_project", "Em đang vẽ / lập trình dự án nhỏ"),
    ("extra_play", "Em đã học xong và xin chơi thêm một chút"),
)

APPEAL_REASONS: tuple[tuple[str, str], ...] = (
    ("school_reference", "Đây là trang / phần mềm phục vụ học tập"),
    ("teacher_assigned", "Thầy/Cô giao bài cần dùng ứng dụng này"),
    ("family_agreed", "Bố/Mẹ đã đồng ý cho em dùng mục này"),
)


EXTRA_TIME_REASON_ICONS: dict[str, str] = {
    "finish_homework": "icon_book_pencil",
    "school_reference": "icon_chalkboard",
    "creative_project": "icon_app",
    "extra_play": "icon_star_heart",
}

APPEAL_REASON_ICONS: dict[str, str] = {
    "school_reference": "icon_book_pencil",
    "teacher_assigned": "icon_chalkboard",
    "family_agreed": "icon_star_heart",
}


def format_duration_vi(total_seconds: int) -> str:
    """Định dạng số giây sang chuỗi tiếng Việt dễ hiểu cho trẻ tiểu học."""
    sec = max(0, int(total_seconds))
    if sec < 60:
        return f"{sec} giây"
    minutes = sec // 60
    if minutes < 60:
        return f"{minutes} phút"
    hours = minutes // 60
    rem_min = minutes % 60
    if rem_min == 0:
        return f"{hours} giờ"
    return f"{hours} giờ {rem_min} phút"


def build_tooltip_text(status: dict[str, Any]) -> str:
    """Tạo dòng chú thích ngắn gọn khi trẻ di chuột vào biểu tượng khay hệ thống."""
    phase = str(status.get("phase", "active"))
    if phase == "grace_period":
        grace = int(status.get("grace_remaining_seconds", 0))
        return f"OGK Đồng hành — Ân hạn lưu bài: {grace} giây!"
    if phase.startswith("locked"):
        return "OGK Đồng hành — Máy đang tạm khóa theo quy ước"
    if phase == "paused_by_parent":
        return "OGK Đồng hành — Ba/Mẹ đang bật tạm nghỉ kiểm soát"
    if phase == "paused_anti_stealth":
        return "OGK Đồng hành — Đang tạm dừng kiểm soát (kiểm tra hiển thị)"
    rem = int(status.get("remaining_seconds", 0))
    return f"OGK Đồng hành — Còn {format_duration_vi(rem)} hôm nay"


def create_tray_icon_image(warning_level: str = "none", size: int = 64) -> Image.Image:
    """Vẽ biểu tượng khay hệ thống sắc nét đổi màu theo mức cảnh báo."""
    palette = {
        "none": (13, 148, 136, 255),
        "10m": (217, 119, 6, 255),
        "5m": (234, 88, 12, 255),
        "1m": (220, 38, 38, 255),
        "grace": (220, 38, 38, 255),
        "locked": (100, 116, 139, 255),
    }
    fill_color = palette.get(warning_level, palette["none"])
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    pad = max(2, size // 16)
    draw.ellipse([pad, pad, size - pad, size - pad], fill=fill_color, outline=(255, 255, 255, 255), width=max(2, size // 20))
    inner = size // 4
    draw.ellipse([inner, inner, size - inner, size - inner], fill=(255, 255, 255, 255))
    cx, cy = size // 2, size // 2
    draw.line([(cx, cy), (cx, cy - size // 6)], fill=fill_color, width=max(2, size // 18))
    draw.line([(cx, cy), (cx + size // 8, cy + size // 14)], fill=fill_color, width=max(2, size // 20))
    return img


@dataclass
class TraySyncSnapshot:
    """Ảnh chụp dữ liệu mới nhất lấy từ `IpcBridgeServer` trong một nhịp làm mới."""

    status: dict[str, Any]
    new_notices: list[dict[str, Any]]
    connected: bool


class TrayUiController:
    """Lớp điều khiển phi-GUI (headless) tách sạch logic IPC khỏi Tkinter để dễ kiểm thử đơn vị."""

    def __init__(self, client: IpcBridgeClient, *, pid: int | None = None) -> None:
        self._client = client
        self._pid = os.getpid() if pid is None else pid
        self.last_notice_seq: int = 0
        self.latest_status: dict[str, Any] = {}
        self.latest_transparency: dict[str, Any] = {}

    def send_heartbeat(self, *, tray_visible: bool = True, session_id: int | None = None) -> bool:
        """Gửi nhịp tim xác nhận biểu tượng khay hệ thống đang hiển thị (NT1 & F5)."""
        try:
            self._client.send_tray_heartbeat(
                tray_visible=tray_visible,
                pid=self._pid,
                session_id=session_id,
            )
            return True
        except Exception as exc:
            logger.debug("Không gửi được tray-heartbeat qua IPC: %s", exc)
            return False

    def poll_updates(self) -> TraySyncSnapshot:
        """Lấy trạng thái mới nhất và các thông báo mới sinh ra từ Service/DNS Proxy."""
        try:
            status = self._client.get_status()
            notices_resp = self._client.get_notices(after_seq=self.last_notice_seq)
            self.latest_status = status
            self.last_notice_seq = int(notices_resp.get("last_seq", self.last_notice_seq))
            new_notices = list(notices_resp.get("notices", []))
            return TraySyncSnapshot(status=status, new_notices=new_notices, connected=True)
        except Exception as exc:
            logger.debug("Lỗi đọc cập nhật IPC: %s", exc)
            return TraySyncSnapshot(status=self.latest_status, new_notices=[], connected=False)

    def fetch_transparency(self) -> dict[str, Any]:
        """Tải dữ liệu màn hình minh bạch NT1 & NT5 ('Hôm nay em đã dùng gì' + Nhật ký luật)."""
        try:
            data = self._client.get_transparency()
            self.latest_transparency = data
            return data
        except Exception as exc:
            logger.debug("Lỗi đọc dữ liệu minh bạch IPC: %s", exc)
            return self.latest_transparency or {
                "today_summary": {},
                "recent_audit": [],
                "child_requests": [],
                "privacy_explainer": PRIMARY_SCHOOL_PRIVACY_CARD,
            }

    def submit_extra_time(self, *, minutes: int, reason_code: str, note: str = "") -> dict[str, Any]:
        """Gửi yêu cầu 'Xin thêm giờ' lên phụ huynh (NT3)."""
        return self._client.request_extra_time(minutes=minutes, reason_code=reason_code, note=note)

    def submit_appeal(self, *, target_type: str, subject: str, reason_code: str, note: str = "") -> dict[str, Any]:
        """Gửi báo cáo 'Em nghĩ trang/ứng dụng này bị chặn nhầm' (NT3)."""
        return self._client.report_false_positive(
            target_type=target_type,
            subject=subject,
            reason_code=reason_code,
            note=note,
        )

    def submit_uninstall(self, *, parent_password: str, reason: str = "") -> tuple[bool, str]:
        """Gửi yêu cầu gỡ cài đặt hợp pháp có mật khẩu phụ huynh (F4)."""
        code, body = self._client.request_uninstall(parent_password=parent_password, reason=reason)
        return (code == 200 and bool(body.get("approved"))), str(body.get("message_vi", ""))


class _CanvasSpriteButton:
    """Nút bấm 2.5D bóng bẩy vẽ trực tiếp trên `tk.Canvas` (hỗ trợ alpha hoàn hảo, hover & nhấn)."""

    def __init__(
        self,
        canvas: Any,
        *,
        x: int,
        y: int,
        normal_im: Image.Image,
        hover_im: Image.Image,
        pressed_im: Image.Image,
        command: Callable[[], None],
        anchor: str = "nw",
        tag: str,
    ) -> None:
        self._canvas = canvas
        self._command = command
        self._tag = tag
        self._ph_normal = ImageTk.PhotoImage(normal_im)
        self._ph_hover = ImageTk.PhotoImage(hover_im)
        self._ph_pressed = ImageTk.PhotoImage(pressed_im)
        self._hovering = False
        self.item_id = canvas.create_image(x, y, image=self._ph_normal, anchor=anchor, tags=(tag,))

        canvas.tag_bind(self.item_id, "<Enter>", self._on_enter)
        canvas.tag_bind(self.item_id, "<Leave>", self._on_leave)
        canvas.tag_bind(self.item_id, "<Button-1>", self._on_press)
        canvas.tag_bind(self.item_id, "<ButtonRelease-1>", self._on_release)

    def _on_enter(self, _event: Any) -> None:
        self._hovering = True
        self._canvas.itemconfigure(self.item_id, image=self._ph_hover)
        self._canvas.configure(cursor="hand2")

    def _on_leave(self, _event: Any) -> None:
        self._hovering = False
        self._canvas.itemconfigure(self.item_id, image=self._ph_normal)
        self._canvas.configure(cursor="")

    def _on_press(self, _event: Any) -> None:
        self._canvas.itemconfigure(self.item_id, image=self._ph_pressed)

    def _on_release(self, _event: Any) -> None:
        self._canvas.itemconfigure(self.item_id, image=self._ph_hover if self._hovering else self._ph_normal)
        if self._hovering:
            self._command()

    def set_images(self, normal_im: Image.Image, hover_im: Image.Image, pressed_im: Image.Image) -> None:
        self._ph_normal = ImageTk.PhotoImage(normal_im)
        self._ph_hover = ImageTk.PhotoImage(hover_im)
        self._ph_pressed = ImageTk.PhotoImage(pressed_im)
        self._canvas.itemconfigure(self.item_id, image=self._ph_hover if self._hovering else self._ph_normal)


class _GlossyPillToggle:
    """Cụm nút Pill 2.5D tùy chỉnh độ phân giải 2x HiDPI (thay thế `CTkSegmentedButton` xám)."""

    def __init__(
        self,
        parent: Any,
        assets: UiAssetPack,
        *,
        style: str,
        width: int,
        height: int,
        items: list[tuple[str, str, str | None]],
        initial_value: str,
        font_size: int = 14,
        on_change: Callable[[str], None] | None = None,
    ) -> None:
        import customtkinter as ctk

        self._assets = assets
        self._style = style
        self._width = width
        self._height = height
        self._items = items  # [(value, display_label, icon_name), ...]
        self._options = [(lbl, ic) for _, lbl, ic in items]
        self._font_size = font_size
        self._on_change = on_change
        self._selected_idx = next((i for i, it in enumerate(items) if it[0] == initial_value), 0)
        self._hover_idx: int | None = None
        self._ctk = ctk
        self._img_ref: Any = None

        self.widget = ctk.CTkLabel(parent, text="", width=width, height=height, fg_color="transparent", cursor="hand2")
        self._render()

        self.widget.bind("<Motion>", self._on_motion)
        self.widget.bind("<Leave>", self._on_leave)
        self.widget.bind("<Button-1>", self._on_click)

    @property
    def value(self) -> str:
        return self._items[self._selected_idx][0]

    def _slot_from_x(self, x: int) -> int:
        actual_w = max(1, self.widget.winfo_width())
        idx = int((x / float(actual_w)) * len(self._items))
        return max(0, min(len(self._items) - 1, idx))

    def _render(self) -> None:
        hi = 2
        im = self._assets.render_pill_segment_bar(
            self._style,
            self._width * hi,
            self._height * hi,
            self._options,
            self._selected_idx,
            hover_index=self._hover_idx,
            font_size=self._font_size * hi,
        )
        self._img_ref = self._ctk.CTkImage(light_image=im, dark_image=im, size=(self._width, self._height))
        self.widget.configure(image=self._img_ref)

    def _on_motion(self, event: Any) -> None:
        idx = self._slot_from_x(event.x)
        if idx != self._hover_idx:
            self._hover_idx = idx
            self._render()

    def _on_leave(self, _event: Any) -> None:
        if self._hover_idx is not None:
            self._hover_idx = None
            self._render()

    def _on_click(self, event: Any) -> None:
        idx = self._slot_from_x(event.x)
        if idx != self._selected_idx:
            self._selected_idx = idx
            self._render()
            if self._on_change is not None:
                self._on_change(self.value)


class _GlossyRadioCardGroup:
    """Nhóm thẻ Radio Card 2.5D bấm trực tiếp (thay thế `CTkOptionMenu` mặc định của Windows)."""

    def __init__(
        self,
        parent: Any,
        assets: UiAssetPack,
        *,
        style: str,
        width: int,
        card_height: int,
        items: list[tuple[str, str, str | None]],
        initial_value: str | None = None,
        font_size: int = 13,
        gap_y: int = 4,
    ) -> None:
        import customtkinter as ctk

        self._assets = assets
        self._style = style
        self._width = width
        self._card_h = card_height
        self._items = items  # [(code, label, icon_name), ...]
        self._font_size = font_size
        self._ctk = ctk
        self._selected_idx = (
            next((i for i, it in enumerate(items) if it[0] == initial_value), 0)
            if initial_value is not None
            else 0
        )
        self._hover_idx: int | None = None
        self._labels: list[Any] = []
        self._img_refs: list[Any] = [None] * len(items)

        self.frame = ctk.CTkFrame(parent, fg_color="transparent")
        for idx in range(len(items)):
            lbl = ctk.CTkLabel(
                self.frame,
                text="",
                width=width,
                height=card_height,
                fg_color="transparent",
                cursor="hand2",
            )
            lbl.pack(pady=(0 if idx == 0 else gap_y, 0))
            lbl.bind("<Enter>", lambda _e, i=idx: self._set_hover(i))
            lbl.bind("<Leave>", lambda _e, i=idx: self._clear_hover(i))
            lbl.bind("<Button-1>", lambda _e, i=idx: self.select_index(i))
            self._labels.append(lbl)
            self._render_one(idx)

    @property
    def value(self) -> str:
        return self._items[self._selected_idx][0]

    def select_index(self, idx: int) -> None:
        if idx == self._selected_idx or not (0 <= idx < len(self._items)):
            return
        prev = self._selected_idx
        self._selected_idx = idx
        self._render_one(prev)
        self._render_one(idx)

    def _set_hover(self, idx: int) -> None:
        if self._hover_idx != idx:
            prev = self._hover_idx
            self._hover_idx = idx
            if prev is not None:
                self._render_one(prev)
            self._render_one(idx)

    def _clear_hover(self, idx: int) -> None:
        if self._hover_idx == idx:
            self._hover_idx = None
            self._render_one(idx)

    def _render_one(self, idx: int) -> None:
        hi = 2
        _code, text, icon_name = self._items[idx]
        im = self._assets.render_radio_card(
            self._style,
            self._width * hi,
            self._card_h * hi,
            text,
            icon_name=icon_name,
            selected=(idx == self._selected_idx),
            hovered=(idx == self._hover_idx),
            font_size=self._font_size * hi,
        )
        cimg = self._ctk.CTkImage(light_image=im, dark_image=im, size=(self._width, self._card_h))
        self._img_refs[idx] = cimg
        self._labels[idx].configure(image=cimg)


class OgkTrayApplication:
    """Ứng dụng Khay hệ thống + Giao diện Casual 3D Game UI Minh bạch cho Trẻ (`pystray` + `CustomTkinter`)."""

    # Kích thước logic chuẩn 16:9 sắc nét (khớp nền 1024x576 và cân đối cả 3 tab)
    WIN_W = 1040
    WIN_H = 620
    SIDEBAR_X = 16
    SIDEBAR_Y = 16
    SIDEBAR_W = 246
    CONTENT_X = 290
    CONTENT_W = 720

    def __init__(
        self,
        controller: TrayUiController,
        *,
        demo_server: IpcBridgeServer | None = None,
        demo_enforcer: TimeEnforcer | None = None,
        start_visible: bool = False,
        assets: UiAssetPack | None = None,
    ) -> None:
        self._controller = controller
        self._demo_server = demo_server
        self._demo_enforcer = demo_enforcer
        self._start_visible = start_visible
        self._assets = assets or UiAssetPack()

        self._stop_event = threading.Event()
        self._ui_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._tray_icon: Any = None
        self._root: Any = None
        self._canvas: Any = None

        self._active_tab = TAB_CLOCK
        self._last_warning_level = "none"
        self._current_child_name = "Bé Bình (Lớp 4)"
        self._latest_status: dict[str, Any] = {}
        self._scale: float = 1.0

        # Giữ tham chiếu ImageTk.PhotoImage tránh GC của Tkinter
        self._photos: dict[str, Any] = {}
        self._nav_buttons: dict[str, _CanvasSpriteButton] = {}
        self._tab1_buttons: list[_CanvasSpriteButton] = []
        self._tab2_refresh_btn: _CanvasSpriteButton | None = None
        self._uninstall_btn: _CanvasSpriteButton | None = None

        # Canvas item IDs động
        self._id_sidebar_name: int | None = None
        self._id_greeting: int | None = None
        self._id_clock_remaining: int | None = None
        self._id_clock_sub: int | None = None
        self._id_progress_bar: int | None = None
        self._id_gaming_chip: int | None = None
        self._id_grace_banner: int | None = None

        # Khung nội dung cuộn cho Tab 2 và Tab 3
        self._tab2_frame: Any = None
        self._tab2_win_id: int | None = None
        self._tab3_frame: Any = None
        self._tab3_win_id: int | None = None

        self._lbl_today_body: Any = None
        self._lbl_audit_body: Any = None
        self._lbl_requests_body: Any = None

    def _px(self, val: float) -> int:
        """Quy đổi tọa độ/kích thước logic sang điểm ảnh vật lý HiDPI."""
        return max(1, int(round(val * self._scale)))

    def run(self) -> None:
        """Khởi động biểu tượng khay hệ thống (luôn hiện) và vòng lặp giao diện CustomTkinter."""
        import customtkinter as ctk
        import pystray

        ctk.set_appearance_mode("light")
        ctk.set_default_color_theme("blue")

        # 1) Khởi tạo biểu tượng System Tray luôn hiển thị (NT1)
        tray_started = self._start_tray_icon(pystray)
        if not tray_started:
            self._controller.send_heartbeat(tray_visible=False)
            logger.error("NT1/F5: Không thể hiển thị biểu tượng khay hệ thống -> dừng Tray UI.")
            return

        # 2) Luồng nền gửi heartbeat 12s/lần + kiểm tra cập nhật IPC mỗi 1.5s
        self._controller.send_heartbeat(tray_visible=True)
        bg = threading.Thread(target=self._background_sync_loop, name="ogk-tray-sync", daemon=True)
        bg.start()

        # 3) Cửa sổ chính CustomTkinter trên main thread (giữ nguyên nhận diện HiDPI tự nhiên)
        self._root = ctk.CTk()
        self._root.title("OGK — Người bạn đồng hành cùng em")
        self._root.geometry(f"{self.WIN_W}x{self.WIN_H}")
        self._root.resizable(False, False)
        self._root.protocol("WM_DELETE_WINDOW", self._minimize_to_tray)

        self._build_main_ui(ctk)
        if not self._start_visible:
            self._root.withdraw()

        self._root.after(150, self._process_ui_queue)
        try:
            self._root.mainloop()
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        """Dừng gọn luồng nền và biểu tượng khay hệ thống."""
        self._stop_event.set()
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
            self._tray_icon = None

    def _start_tray_icon(self, pystray_mod: Any) -> bool:
        try:
            menu = pystray_mod.Menu(
                pystray_mod.MenuItem("Mở bảng đồng hành OGK", lambda: self._ui_queue.put(("show_tab", TAB_CLOCK)), default=True),
                pystray_mod.MenuItem("Xin thêm giờ...", lambda: self._ui_queue.put(("open_extra_time", None))),
                pystray_mod.MenuItem("Hôm nay em đã dùng gì?", lambda: self._ui_queue.put(("show_tab", TAB_TODAY))),
                pystray_mod.MenuItem("Ứng dụng này ghi nhận gì về em?", lambda: self._ui_queue.put(("show_tab", TAB_PRIVACY))),
                pystray_mod.Menu.SEPARATOR,
                pystray_mod.MenuItem("Gỡ cài đặt (Dành cho Ba/Mẹ)...", lambda: self._ui_queue.put(("open_uninstall", None))),
            )
            icon = pystray_mod.Icon(
                name="OGK-Agent",
                icon=create_tray_icon_image("none"),
                title="OGK Đồng hành — Đang khởi động...",
                menu=menu,
            )
            self._tray_icon = icon
            icon.run_detached()
            try:
                icon.notify(
                    "OGK đang đồng hành cùng em hôm nay! Nhấn vào biểu tượng để xem thời gian còn lại.",
                    "OGK Xin chào!",
                )
            except Exception:
                pass
            return True
        except Exception as exc:
            logger.exception("Khởi tạo biểu tượng System Tray thất bại: %s", exc)
            return False

    def _background_sync_loop(self) -> None:
        last_hb = time.monotonic()
        while not self._stop_event.is_set():
            now = time.monotonic()
            if (now - last_hb) >= 12.0:
                self._controller.send_heartbeat(tray_visible=True)
                last_hb = now

            if self._demo_enforcer is not None:
                self._demo_enforcer.tick()

            snap = self._controller.poll_updates()
            if snap.connected:
                self._ui_queue.put(("status", snap.status))
                for notice in snap.new_notices:
                    self._ui_queue.put(("notice", notice))
            self._stop_event.wait(1.5)

    def _minimize_to_tray(self) -> None:
        if self._demo_server is not None:
            self._stop_event.set()
            if self._root is not None:
                self._root.destroy()
            return
        if self._root is not None:
            self._root.withdraw()

    def _show_window(self, tab_name: str | None = None) -> None:
        if self._root is None:
            return
        self._root.deiconify()
        self._root.lift()
        self._root.focus_force()
        if tab_name:
            self._switch_tab(tab_name)
        self._refresh_transparency_views()

    # ------------------------------------------------------------------
    # Dựng giao diện 2 cột Casual 3D Game UI trên nền background.png
    # ------------------------------------------------------------------

    def _build_main_ui(self, ctk: Any) -> None:
        import tkinter as tk

        # Đọc hệ số phóng HiDPI thực tế của Windows (1.0 / 1.25 / 1.5 / 2.0) để dựng Canvas sắc nét 1:1
        try:
            self._scale = max(1.0, float(self._root._get_window_scaling()))
        except Exception:
            self._scale = 1.0

        px = self._px
        cw, ch = px(self.WIN_W), px(self.WIN_H)
        self._canvas = tk.Canvas(
            self._root,
            width=cw,
            height=ch,
            highlightthickness=0,
            bd=0,
            bg="#0E243D",
        )
        self._canvas.pack(fill="both", expand=True)

        # 1) Nền 3D + Sidebar kính mờ Frosted Navy + Avatar + Logo OGK góc phải (native HiDPI)
        backdrop_im = self._assets.render_backdrop(
            cw,
            ch,
            sidebar_x=px(self.SIDEBAR_X),
            sidebar_y=px(self.SIDEBAR_Y),
            sidebar_w=px(self.SIDEBAR_W),
            logo_w=px(192),
            scale=self._scale,
        )
        self._photos["backdrop"] = ImageTk.PhotoImage(backdrop_im)
        self._canvas.create_image(0, 0, image=self._photos["backdrop"], anchor="nw")

        # 2) Chữ hồ sơ bé trên thẻ đầu Sidebar (cỡ âm = điểm ảnh vật lý chuẩn xác theo DPI)
        self._id_sidebar_name = self._canvas.create_text(
            px(self.SIDEBAR_X + 86),
            px(self.SIDEBAR_Y + 41),
            text=self._current_child_name,
            fill="#FFFFFF",
            font=("Segoe UI", -px(15), "bold"),
            anchor="w",
        )
        self._canvas.create_text(
            px(self.SIDEBAR_X + 86),
            px(self.SIDEBAR_Y + 63),
            text="OGK Đồng hành",
            fill="#93C5FD",
            font=("Segoe UI", -px(13)),
            anchor="w",
        )

        # 3) 3 nút điều hướng Sidebar (Icon [0,0], [0,1], [0,2])
        nav_w, nav_h = px(220), px(48)
        nav_specs = (
            (TAB_CLOCK, "icon_clock", px(self.SIDEBAR_Y + 114)),
            (TAB_TODAY, "icon_chart", px(self.SIDEBAR_Y + 172)),
            (TAB_PRIVACY, "icon_shield_heart", px(self.SIDEBAR_Y + 230)),
        )
        for tab_label, icon_key, ny in nav_specs:
            is_act = tab_label == self._active_tab
            im_norm = self._assets.render_sidebar_nav_button(nav_w, nav_h, tab_label, icon_name=icon_key, active=is_act, hovered=False)
            im_hov = self._assets.render_sidebar_nav_button(nav_w, nav_h, tab_label, icon_name=icon_key, active=is_act, hovered=True)
            btn = _CanvasSpriteButton(
                self._canvas,
                x=px(self.SIDEBAR_X + 13),
                y=ny,
                normal_im=im_norm,
                hover_im=im_hov,
                pressed_im=im_hov,
                command=lambda t=tab_label: self._switch_tab(t),
                tag=f"nav_{icon_key}",
            )
            self._nav_buttons[tab_label] = btn

        # 4) Đáy Sidebar: Nút Xanh ngọc + Icon [1,2] + Gỡ cài đặt (Ba/Mẹ)
        un_w, un_h = px(216), px(48)
        self._uninstall_btn = _CanvasSpriteButton(
            self._canvas,
            x=px(self.SIDEBAR_X + 15),
            y=ch - px(self.SIDEBAR_Y + 14) - un_h,
            normal_im=self._assets.render_glossy_button("teal", un_w, un_h, "Gỡ cài đặt (Ba/Mẹ)", icon_name="icon_gear_lock", icon_size=px(22), font_size=px(13), state="normal"),
            hover_im=self._assets.render_glossy_button("teal", un_w, un_h, "Gỡ cài đặt (Ba/Mẹ)", icon_name="icon_gear_lock", icon_size=px(22), font_size=px(13), state="hover"),
            pressed_im=self._assets.render_glossy_button("teal", un_w, un_h, "Gỡ cài đặt (Ba/Mẹ)", icon_name="icon_gear_lock", icon_size=px(22), font_size=px(13), state="pressed"),
            command=self._open_uninstall_dialog,
            tag="btn_uninstall",
        )

        # 5) Lời chào nổi bật phía trên bên trái khu vực chính
        self._render_greeting(self._current_child_name)

        # 6) Dựng sẵn 3 Tab nội dung
        self._build_tab1_clock_canvas()
        self._build_tab2_today_panel(ctk)
        self._build_tab3_privacy_panel(ctk)

        self._switch_tab(self._active_tab)
        # Nạp ngay trạng thái ban đầu trước khi vòng lặp nền chạy nhịp đầu
        initial_snap = self._controller.poll_updates()
        if initial_snap.connected:
            self._apply_status_to_ui(initial_snap.status)
        self._refresh_transparency_views()

    def _render_greeting(self, child_name: str) -> None:
        self._current_child_name = child_name
        greet_im = self._assets.render_greeting_banner(child_name, max_width=520, scale=self._scale)
        self._photos["greeting"] = ImageTk.PhotoImage(greet_im)
        if self._id_greeting is None:
            self._id_greeting = self._canvas.create_image(
                self._px(self.CONTENT_X),
                self._px(20),
                image=self._photos["greeting"],
                anchor="nw",
            )
        else:
            self._canvas.itemconfigure(self._id_greeting, image=self._photos["greeting"])

        if self._id_sidebar_name is not None:
            self._canvas.itemconfigure(self._id_sidebar_name, text=child_name)

    def _build_tab1_clock_canvas(self) -> None:
        """Tab 1: Đồng hồ của em — vẽ trực tiếp trên Canvas ở độ phân giải vật lý HiDPI."""
        px = self._px
        tag = "tab_clock"
        card_w, card_h = px(684), px(246)
        pad = px(16)
        card_x, card_y = px(self.CONTENT_X), px(134)

        card_im = self._assets.render_white_card(card_w, card_h, radius=px(22), shadow_pad=pad)
        self._photos["tab1_card"] = ImageTk.PhotoImage(card_im)
        self._canvas.create_image(card_x - pad, card_y - pad, image=self._photos["tab1_card"], anchor="nw", tags=(tag,))

        # Icon đồng hồ [0,0] + Tiêu đề lớn màu xanh ngọc
        ic_clock = self._assets.get_icon("icon_clock", px(56))
        if ic_clock is not None:
            self._photos["tab1_icon_clock"] = ImageTk.PhotoImage(ic_clock)
            self._canvas.create_image(card_x + px(34), card_y + px(24), image=self._photos["tab1_icon_clock"], anchor="nw", tags=(tag,))

        self._id_clock_remaining = self._canvas.create_text(
            card_x + px(104),
            card_y + px(42),
            text="Còn lại: -- phút",
            fill=PALETTE["teal_dark"],
            font=("Segoe UI", -px(34), "bold"),
            anchor="w",
            tags=(tag,),
        )
        self._id_clock_sub = self._canvas.create_text(
            card_x + px(106),
            card_y + px(76),
            text="Đang kết nối với dịch vụ OGK...",
            fill=PALETTE["text_muted"],
            font=("Segoe UI", -px(16)),
            anchor="w",
            tags=(tag,),
        )

        # Thanh tiến trình 3 lớp (pb_track + CROP pb_fill + pb_thumb, H_bar=26px, H_total=45px)
        pbar_im = self._assets.render_progress_bar(px(612), px(26), 1.0)
        self._photos["pbar"] = ImageTk.PhotoImage(pbar_im)
        self._id_progress_bar = self._canvas.create_image(
            card_x + px(36),
            card_y + px(110),
            image=self._photos["pbar"],
            anchor="nw",
            tags=(tag,),
        )

        # Chip ngân sách nhóm ứng dụng + Icon tay cầm [2,0]
        chip_im = self._assets.render_gaming_chip(
            "Ngân sách nhóm ứng dụng — gaming: còn 45 phút",
            max_width=px(610),
            height=px(38),
        )
        self._photos["gaming_chip"] = ImageTk.PhotoImage(chip_im)
        self._id_gaming_chip = self._canvas.create_image(
            card_x + px(36),
            card_y + px(174),
            image=self._photos["gaming_chip"],
            anchor="nw",
            tags=(tag,),
        )

        # Dòng cảnh báo 60 giây ân hạn (ẩn khi bình thường, hiện đỏ nổi bật khi grace/locked)
        self._id_grace_banner = self._canvas.create_text(
            card_x + card_w // 2,
            card_y + px(226),
            text="",
            fill=PALETTE["danger_dark"],
            font=("Segoe UI", -px(14), "bold"),
            anchor="center",
            tags=(tag,),
        )

        # Hàng 2 nút hành động chính bóng bẩy bên dưới thẻ
        act_y = card_y + card_h + px(20)
        b1_w, b1_h = px(326), px(70)
        btn_extra = _CanvasSpriteButton(
            self._canvas,
            x=card_x,
            y=act_y,
            normal_im=self._assets.render_glossy_button("blue", b1_w, b1_h, "Xin thêm giờ (NT3)", icon_name="icon_clock_plus", icon_size=px(34), font_size=px(17), state="normal"),
            hover_im=self._assets.render_glossy_button("blue", b1_w, b1_h, "Xin thêm giờ (NT3)", icon_name="icon_clock_plus", icon_size=px(34), font_size=px(17), state="hover"),
            pressed_im=self._assets.render_glossy_button("blue", b1_w, b1_h, "Xin thêm giờ (NT3)", icon_name="icon_clock_plus", icon_size=px(34), font_size=px(17), state="pressed"),
            command=self._open_extra_time_dialog,
            tag=tag,
        )
        self._tab1_buttons.append(btn_extra)

        b2_w, b2_h = px(334), px(70)
        rib_top = self._assets.ribbon_top_pad(b2_h)
        btn_appeal = _CanvasSpriteButton(
            self._canvas,
            x=card_x + b1_w + px(16),
            y=act_y - rib_top,  # Bù chính xác chiều cao ruy-băng để 2 thân nút thẳng hàng tuyệt đối ở mọi DPI
            normal_im=self._assets.render_glossy_button("orange", b2_w, b2_h, "Em nghĩ bị chặn nhầm (NT3)", icon_name="icon_alert_orange", icon_size=px(28), font_size=px(15), state="normal", ribbon_text="Báo lỗi"),
            hover_im=self._assets.render_glossy_button("orange", b2_w, b2_h, "Em nghĩ bị chặn nhầm (NT3)", icon_name="icon_alert_orange", icon_size=px(28), font_size=px(15), state="hover", ribbon_text="Báo lỗi"),
            pressed_im=self._assets.render_glossy_button("orange", b2_w, b2_h, "Em nghĩ bị chặn nhầm (NT3)", icon_name="icon_alert_orange", icon_size=px(28), font_size=px(15), state="pressed", ribbon_text="Báo lỗi"),
            command=lambda: self._open_appeal_dialog("domain", ""),
            tag=tag,
        )
        self._tab1_buttons.append(btn_appeal)

        # Khối Chế độ Demo kiểm thử nhanh (CHỈ hiện khi có demo_server / OGK_DEV_MODE=1)
        if self._demo_server is not None:
            demo_y = act_y + b1_h + px(22)
            demo_w, demo_h = card_w, px(94)
            demo_pad = px(12)
            demo_card = self._assets.render_white_card(
                demo_w,
                demo_h,
                radius=px(18),
                fill=(255, 255, 255, 228),
                border=(255, 255, 255, 245),
                shadow_pad=demo_pad,
            )
            self._photos["demo_card"] = ImageTk.PhotoImage(demo_card)
            self._canvas.create_image(card_x - demo_pad, demo_y - demo_pad, image=self._photos["demo_card"], anchor="nw", tags=(tag,))
            self._canvas.create_text(
                card_x + px(20),
                demo_y + px(19),
                text="Chế độ Demo kiểm thử nhanh (OGK_DEV_MODE=1):",
                fill="#1565C0",
                font=("Segoe UI", -px(14), "bold"),
                anchor="w",
                tags=(tag,),
            )

            demo_specs = (
                ("Thử Popup chặn App", self._demo_trigger_block_app, card_x + px(20), px(206)),
                ("Thử Nhắc 20-20-20", self._demo_trigger_eye_rest, card_x + px(240), px(206)),
                ("Thử Ba/Mẹ +15p", self._demo_trigger_add_15m, card_x + px(460), px(204)),
            )
            for label, cb, dx, dw in demo_specs:
                dbtn = _CanvasSpriteButton(
                    self._canvas,
                    x=dx,
                    y=demo_y + px(38),
                    normal_im=self._assets.render_glossy_button("blue", dw, px(42), label, font_size=px(13), state="normal"),
                    hover_im=self._assets.render_glossy_button("blue", dw, px(42), label, font_size=px(13), state="hover"),
                    pressed_im=self._assets.render_glossy_button("blue", dw, px(42), label, font_size=px(13), state="pressed"),
                    command=cb,
                    tag=tag,
                )
                self._tab1_buttons.append(dbtn)

    def _build_tab2_today_panel(self, ctk: Any) -> None:
        """Tab 2: Hôm nay em đã dùng gì — Nút làm mới xanh dương + 3 thẻ trắng bo góc hỗ trợ cuộn."""
        import tkinter as tk

        px = self._px
        tag = "tab_today"
        # Nút xanh dương nhỏ góc trên bên phải
        ref_w, ref_h = px(224), px(42)
        self._tab2_refresh_btn = _CanvasSpriteButton(
            self._canvas,
            x=px(self.CONTENT_X + 684) - ref_w,
            y=px(134),
            normal_im=self._assets.render_glossy_button("blue", ref_w, ref_h, "Làm mới dữ liệu hôm nay", font_size=px(13), state="normal"),
            hover_im=self._assets.render_glossy_button("blue", ref_w, ref_h, "Làm mới dữ liệu hôm nay", font_size=px(13), state="hover"),
            pressed_im=self._assets.render_glossy_button("blue", ref_w, ref_h, "Làm mới dữ liệu hôm nay", font_size=px(13), state="pressed"),
            command=self._refresh_transparency_views,
            tag=tag,
        )

        # Thẻ nền bo góc 22px + đổ bóng mềm vẽ bằng Pillow trên Canvas (không bị góc vuông cứng)
        panel_w, panel_h, pad = px(684), px(408), px(14)
        panel_x, panel_y = px(self.CONTENT_X), px(184)
        tab2_bg_im = self._assets.render_white_card(
            panel_w,
            panel_h,
            radius=px(22),
            fill=(238, 245, 252, 250),
            border=(255, 255, 255, 255),
            shadow_pad=pad,
        )
        self._photos["tab2_card"] = ImageTk.PhotoImage(tab2_bg_im)
        self._canvas.create_image(panel_x - pad, panel_y - pad, image=self._photos["tab2_card"], anchor="nw", tags=(tag,))

        # Khung host trực tiếp trên Canvas ở kích thước vật lý HiDPI để nhúng CTkScrollableFrame an toàn
        inset = px(10)
        host = tk.Frame(self._canvas, bg="#EEF5FC", width=panel_w - 2 * inset, height=panel_h - 2 * inset, bd=0, highlightthickness=0)
        host.pack_propagate(False)
        self._tab2_host = host

        self._tab2_frame = ctk.CTkScrollableFrame(
            host,
            corner_radius=0,
            fg_color="#EEF5FC",
            border_width=0,
            scrollbar_button_color="#94A3B8",
            scrollbar_button_hover_color="#64748B",
        )
        self._tab2_frame.pack(fill="both", expand=True)

        # Thẻ 1: Báo cáo hôm nay (kèm icon [0,1])
        c1 = ctk.CTkFrame(self._tab2_frame, fg_color="#FFFFFF", corner_radius=16, border_width=1, border_color="#DBEAFE")
        c1.pack(fill="x", padx=6, pady=(4, 10))
        h1 = ctk.CTkFrame(c1, fg_color="transparent")
        h1.pack(fill="x", padx=14, pady=(12, 4))
        ic_chart = self._assets.get_icon("icon_chart", 56)
        if ic_chart is not None:
            self._photos["ctk_chart"] = ctk.CTkImage(light_image=ic_chart, dark_image=ic_chart, size=(28, 28))
            ctk.CTkLabel(h1, text="", image=self._photos["ctk_chart"]).pack(side="left", padx=(0, 8))
        ctk.CTkLabel(
            h1,
            text="Báo cáo hôm nay (giống hệt màn hình Ba/Mẹ xem):",
            font=("Segoe UI", 14, "bold"),
            text_color=PALETTE["teal_dark"],
            anchor="w",
        ).pack(side="left")
        self._lbl_today_body = ctk.CTkLabel(
            c1,
            text="Đang tải dữ liệu...",
            font=("Segoe UI", 13),
            text_color=PALETTE["text_dark"],
            justify="left",
            wraplength=565,
            anchor="w",
        )
        self._lbl_today_body.pack(fill="x", padx=16, pady=(2, 14))

        # Thẻ 2: Nhật ký thay đổi luật của Ba/Mẹ (NT5)
        c2 = ctk.CTkFrame(self._tab2_frame, fg_color="#FFFFFF", corner_radius=16, border_width=1, border_color="#DBEAFE")
        c2.pack(fill="x", padx=6, pady=(0, 10))
        ctk.CTkLabel(
            c2,
            text="Nhật ký thay đổi luật của Ba/Mẹ (NT5 — Minh bạch hai chiều):",
            font=("Segoe UI", 14, "bold"),
            text_color="#1565C0",
            anchor="w",
        ).pack(fill="x", padx=16, pady=(12, 4))
        self._lbl_audit_body = ctk.CTkLabel(
            c2,
            text="Đang tải nhật ký...",
            font=("Segoe UI", 13),
            text_color=PALETTE["text_dark"],
            justify="left",
            wraplength=565,
            anchor="w",
        )
        self._lbl_audit_body.pack(fill="x", padx=16, pady=(2, 14))

        # Thẻ 3: Các yêu cầu em đã gửi & phản hồi
        c3 = ctk.CTkFrame(self._tab2_frame, fg_color="#FFFFFF", corner_radius=16, border_width=1, border_color="#DBEAFE")
        c3.pack(fill="x", padx=6, pady=(0, 6))
        ctk.CTkLabel(
            c3,
            text="Các yêu cầu em đã gửi & phản hồi:",
            font=("Segoe UI", 14, "bold"),
            text_color=PALETTE["warning_dark"],
            anchor="w",
        ).pack(fill="x", padx=16, pady=(12, 4))
        self._lbl_requests_body = ctk.CTkLabel(
            c3,
            text="Em chưa gửi yêu cầu nào hôm nay.",
            font=("Segoe UI", 13),
            text_color=PALETTE["text_dark"],
            justify="left",
            wraplength=565,
            anchor="w",
        )
        self._lbl_requests_body.pack(fill="x", padx=16, pady=(2, 14))

        self._tab2_win_id = self._canvas.create_window(
            panel_x + inset,
            panel_y + inset,
            window=host,
            anchor="nw",
            tags=(tag,),
        )

    def _build_tab3_privacy_panel(self, ctk: Any) -> None:
        """Tab 3: Minh bạch & An toàn — 3 thẻ phân màu pastel đúng chuẩn Design System + hỗ trợ cuộn."""
        import tkinter as tk

        px = self._px
        tag = "tab_privacy"
        card_info = PRIMARY_SCHOOL_PRIVACY_CARD

        panel_w, panel_h, pad = px(684), px(458), px(14)
        panel_x, panel_y = px(self.CONTENT_X), px(134)
        tab3_bg_im = self._assets.render_white_card(
            panel_w,
            panel_h,
            radius=px(22),
            fill=(255, 255, 255, 252),
            border=(255, 255, 255, 255),
            shadow_pad=pad,
        )
        self._photos["tab3_card"] = ImageTk.PhotoImage(tab3_bg_im)
        self._canvas.create_image(panel_x - pad, panel_y - pad, image=self._photos["tab3_card"], anchor="nw", tags=(tag,))

        inset = px(10)
        host = tk.Frame(self._canvas, bg="#FFFFFF", width=panel_w - 2 * inset, height=panel_h - 2 * inset, bd=0, highlightthickness=0)
        host.pack_propagate(False)
        self._tab3_host = host

        self._tab3_frame = ctk.CTkScrollableFrame(
            host,
            corner_radius=0,
            fg_color="#FFFFFF",
            border_width=0,
            scrollbar_button_color="#94A3B8",
            scrollbar_button_hover_color="#64748B",
        )
        self._tab3_frame.pack(fill="both", expand=True)

        ctk.CTkLabel(
            self._tab3_frame,
            text=card_info["title"],
            font=("Segoe UI", 17, "bold"),
            text_color=PALETTE["teal_dark"],
            anchor="w",
        ).pack(fill="x", padx=12, pady=(4, 2))
        ctk.CTkLabel(
            self._tab3_frame,
            text=card_info["subtitle"],
            font=("Segoe UI", 12),
            text_color=PALETTE["text_muted"],
            wraplength=580,
            justify="left",
            anchor="w",
        ).pack(fill="x", padx=12, pady=(0, 6))

        # Thẻ 1: CÓ ghi nhận (#E8FBF3 / #0F8A73 + Icon [2,1])
        box_yes = ctk.CTkFrame(
            self._tab3_frame,
            fg_color=PALETTE["privacy_yes_bg"],
            corner_radius=14,
            border_width=1,
            border_color="#A7F3D0",
        )
        box_yes.pack(fill="x", padx=8, pady=4)
        hy = ctk.CTkFrame(box_yes, fg_color="transparent")
        hy.pack(fill="x", padx=12, pady=(8, 3))
        ic_chk = self._assets.get_icon("icon_check_green", 52)
        if ic_chk is not None:
            self._photos["ctk_chk"] = ctk.CTkImage(light_image=ic_chk, dark_image=ic_chk, size=(26, 26))
            ctk.CTkLabel(hy, text="", image=self._photos["ctk_chk"]).pack(side="left", padx=(0, 8))
        ctk.CTkLabel(
            hy,
            text="1. Những gì OGK CÓ ghi nhận:",
            font=("Segoe UI", 13, "bold"),
            text_color=PALETTE["privacy_yes_title"],
            anchor="w",
        ).pack(side="left")
        for line in card_info["recorded_items"]:
            ctk.CTkLabel(
                box_yes,
                text=f"• {line}",
                font=("Segoe UI", 12),
                text_color=PALETTE["text_dark"],
                wraplength=560,
                justify="left",
                anchor="w",
            ).pack(fill="x", padx=16, pady=1)
        ctk.CTkFrame(box_yes, height=6, fg_color="transparent").pack()

        # Thẻ 2: KHÔNG BAO GIỜ ghi nhận (#FFF0F0 / #C62828)
        box_no = ctk.CTkFrame(
            self._tab3_frame,
            fg_color=PALETTE["privacy_no_bg"],
            corner_radius=14,
            border_width=1,
            border_color="#FECACA",
        )
        box_no.pack(fill="x", padx=8, pady=4)
        ctk.CTkLabel(
            box_no,
            text="2. Những gì OGK KHÔNG BAO GIỜ ghi nhận:",
            font=("Segoe UI", 13, "bold"),
            text_color=PALETTE["privacy_no_title"],
            anchor="w",
        ).pack(fill="x", padx=14, pady=(8, 3))
        for line in card_info["never_recorded_items"]:
            ctk.CTkLabel(
                box_no,
                text=f"• {line}",
                font=("Segoe UI", 12),
                text_color=PALETTE["text_dark"],
                wraplength=560,
                justify="left",
                anchor="w",
            ).pack(fill="x", padx=16, pady=1)
        ctk.CTkFrame(box_no, height=6, fg_color="transparent").pack()

        # Thẻ 3: Tổng đài 111 (#EAF4FF / #1565C0 + Icon [2,2])
        helpline = card_info["emergency_helpline"]
        box_111 = ctk.CTkFrame(
            self._tab3_frame,
            fg_color=PALETTE["privacy_111_bg"],
            corner_radius=14,
            border_width=1,
            border_color="#BFDBFE",
        )
        box_111.pack(fill="x", padx=8, pady=(4, 6))
        h111 = ctk.CTkFrame(box_111, fg_color="transparent")
        h111.pack(fill="x", padx=12, pady=(8, 3))
        ic_111 = self._assets.get_icon("icon_shield_111", 60)
        if ic_111 is not None:
            self._photos["ctk_111"] = ctk.CTkImage(light_image=ic_111, dark_image=ic_111, size=(30, 30))
            ctk.CTkLabel(h111, text="", image=self._photos["ctk_111"]).pack(side="left", padx=(0, 8))
        ctk.CTkLabel(
            h111,
            text=f"An toàn ưu tiên tuyệt đối (NT6): {helpline['name']} — Gọi {helpline['phone']}",
            font=("Segoe UI", 13, "bold"),
            text_color=PALETTE["privacy_111_title"],
            wraplength=515,
            justify="left",
            anchor="w",
        ).pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(
            box_111,
            text=f"{helpline['note']}\nDanh sách luôn mở: {', '.join(helpline['allowlist_domains'])}",
            font=("Segoe UI", 12),
            text_color=PALETTE["text_dark"],
            wraplength=560,
            justify="left",
            anchor="w",
        ).pack(fill="x", padx=16, pady=(0, 10))

        self._tab3_win_id = self._canvas.create_window(
            panel_x + inset,
            panel_y + inset,
            window=host,
            anchor="nw",
            tags=(tag,),
        )

    def _switch_tab(self, tab_name: str) -> None:
        px = self._px
        self._active_tab = tab_name
        tag_map = {
            TAB_CLOCK: "tab_clock",
            TAB_TODAY: "tab_today",
            TAB_PRIVACY: "tab_privacy",
        }
        icon_map = {
            TAB_CLOCK: "icon_clock",
            TAB_TODAY: "icon_chart",
            TAB_PRIVACY: "icon_shield_heart",
        }
        for tname, tag in tag_map.items():
            state = "normal" if tname == tab_name else "hidden"
            self._canvas.itemconfigure(tag, state=state)

        nav_w, nav_h = px(220), px(48)
        for tname, btn in self._nav_buttons.items():
            is_act = tname == tab_name
            ic = icon_map[tname]
            btn.set_images(
                self._assets.render_sidebar_nav_button(nav_w, nav_h, tname, icon_name=ic, active=is_act, hovered=False),
                self._assets.render_sidebar_nav_button(nav_w, nav_h, tname, icon_name=ic, active=is_act, hovered=True),
                self._assets.render_sidebar_nav_button(nav_w, nav_h, tname, icon_name=ic, active=is_act, hovered=True),
            )

        if tab_name == TAB_TODAY:
            self._refresh_transparency_views()

    # ------------------------------------------------------------------
    # Cập nhật trạng thái thời gian thực từ IPC
    # ------------------------------------------------------------------

    def _process_ui_queue(self) -> None:
        if self._root is None or self._stop_event.is_set():
            return
        try:
            while True:
                action, payload = self._ui_queue.get_nowait()
                if action == "status":
                    self._apply_status_to_ui(payload)
                elif action == "notice":
                    self._show_notice_popup(payload)
                elif action == "show_tab":
                    self._show_window(str(payload))
                elif action == "open_extra_time":
                    self._show_window(TAB_CLOCK)
                    self._open_extra_time_dialog()
                elif action == "open_uninstall":
                    self._show_window()
                    self._open_uninstall_dialog()
        except queue.Empty:
            pass
        if not self._stop_event.is_set() and self._root is not None:
            self._root.after(180, self._process_ui_queue)

    def _apply_status_to_ui(self, status: dict[str, Any]) -> None:
        self._latest_status = status
        child_name = str(status.get("child_display_name", "Bé Bình (Lớp 4)"))
        rem = int(status.get("remaining_seconds", 0))
        quota = max(1, int(status.get("daily_quota_seconds", 1)))
        used = int(status.get("used_seconds_today", 0))
        phase = str(status.get("phase", "active"))
        warn = str(status.get("warning_level", "none"))

        if child_name != self._current_child_name:
            self._render_greeting(child_name)

        rem_color = (
            PALETTE["danger_dark"]
            if warn in {"1m", "grace", "locked"}
            else (PALETTE["warning_dark"] if warn in {"10m", "5m"} else PALETTE["teal_dark"])
        )
        if self._id_clock_remaining is not None:
            self._canvas.itemconfigure(
                self._id_clock_remaining,
                text=f"Còn lại: {format_duration_vi(rem)}",
                fill=rem_color,
            )

        if self._id_clock_sub is not None:
            extra = " · Chế độ ngoại tuyến an toàn (NT6)" if status.get("offline_fail_safe_active") else ""
            self._canvas.itemconfigure(
                self._id_clock_sub,
                text=f"Đã dùng {format_duration_vi(used)} / {format_duration_vi(quota)} hôm nay{extra}",
            )

        if self._id_progress_bar is not None:
            ratio = max(0.0, min(1.0, rem / float(quota)))
            pbar_im = self._assets.render_progress_bar(self._px(612), self._px(26), ratio)
            self._photos["pbar"] = ImageTk.PhotoImage(pbar_im)
            self._canvas.itemconfigure(self._id_progress_bar, image=self._photos["pbar"])

        cat_rem = status.get("category_remaining_seconds", {})
        if self._id_gaming_chip is not None:
            if cat_rem:
                parts = [f"{cat}: còn {format_duration_vi(int(s))}" for cat, s in cat_rem.items()]
                chip_txt = "Ngân sách nhóm ứng dụng — " + " | ".join(parts)
            else:
                chip_txt = "Ngân sách nhóm: Học tập không giới hạn"
            chip_im = self._assets.render_gaming_chip(chip_txt, max_width=self._px(610), height=self._px(38))
            self._photos["gaming_chip"] = ImageTk.PhotoImage(chip_im)
            self._canvas.itemconfigure(self._id_gaming_chip, image=self._photos["gaming_chip"])

        if self._id_grace_banner is not None:
            if phase == "grace_period":
                g = int(status.get("grace_remaining_seconds", 0))
                self._canvas.itemconfigure(
                    self._id_grace_banner,
                    text=f"⏳ Em còn {g} giây ân hạn để lưu bài học trước khi máy khóa nhé!",
                )
            elif phase.startswith("locked"):
                self._canvas.itemconfigure(
                    self._id_grace_banner,
                    text="🔒 Đã đến giờ nghỉ — Em có thể bấm 'Xin thêm giờ (NT3)' gửi Ba/Mẹ nhé.",
                )
            else:
                self._canvas.itemconfigure(self._id_grace_banner, text="")

        if self._tray_icon is not None:
            self._tray_icon.title = build_tooltip_text(status)
            if warn != self._last_warning_level:
                self._last_warning_level = warn
                self._tray_icon.icon = create_tray_icon_image(warn)

    def _refresh_transparency_views(self) -> None:
        data = self._controller.fetch_transparency()
        summary = data.get("today_summary", {})
        lines = [
            f"• Tổng thời gian đã dùng hôm nay: {format_duration_vi(int(summary.get('used_seconds_today', 0)))}",
            f"• Thời gian còn lại: {format_duration_vi(int(summary.get('remaining_seconds', 0)))}",
            f"• Số lần tạm chặn giải thích hôm nay: {int(summary.get('blocked_count', 0))}",
        ]
        top_apps = summary.get("top_apps", [])
        if top_apps:
            lines.append("• Ứng dụng đã mở: " + ", ".join(f"{a['subject']} ({format_duration_vi(a['duration_sec'])})" for a in top_apps[:5]))
        top_domains = summary.get("top_domains", [])
        if top_domains:
            lines.append("• Trang web đã mở: " + ", ".join(f"{d['subject']} ({d['hits']} lượt)" for d in top_domains[:5]))
        if self._lbl_today_body is not None:
            self._lbl_today_body.configure(text="\n".join(lines))

        audits = data.get("recent_audit", [])
        if audits:
            audit_lines = [
                f"• [{a['ts'][:16].replace('T', ' ')}] {a['actor']}: {a['action']}"
                + (f" ({a['old_value']} → {a['new_value']})" if a.get("old_value") or a.get("new_value") else "")
                for a in audits
            ]
        else:
            audit_lines = ["Chưa có thay đổi luật mới từ Ba/Mẹ hôm nay."]
        if self._lbl_audit_body is not None:
            self._lbl_audit_body.configure(text="\n".join(audit_lines))

        reqs = data.get("child_requests", [])
        if reqs:
            req_lines = [
                f"• [{r['status']}] {r['kind']} ({r['subject']}) — {r.get('parent_response_note') or r['reason_code']}"
                for r in reversed(reqs)
            ]
        else:
            req_lines = ["Em chưa gửi yêu cầu nào hôm nay."]
        if self._lbl_requests_body is not None:
            self._lbl_requests_body.configure(text="\n".join(req_lines))

    # ------------------------------------------------------------------
    # Các hộp thoại (Popup) hiện đại theo bộ asset bóng bẩy 2.5D
    # ------------------------------------------------------------------

    def _make_ctk_sprite_button(
        self,
        parent: Any,
        *,
        style: str,
        width: int,
        height: int,
        text: str,
        icon_name: str | None = None,
        font_size: int = 14,
        command: Callable[[], None],
    ) -> Any:
        import customtkinter as ctk

        # Dựng nút ở độ phân giải 2x để CTkImage hiển thị sắc nét trên màn hình HiDPI (125%/150%/200%)
        hi = 2
        im = self._assets.render_glossy_button(
            style,
            width * hi,
            height * hi,
            text,
            icon_name=icon_name,
            icon_size=max(18, int(height * 0.48)) * hi if icon_name else None,
            font_size=font_size * hi,
            state="normal",
        )
        ctk_img = ctk.CTkImage(light_image=im, dark_image=im, size=(width, height))
        btn = ctk.CTkButton(
            parent,
            text="",
            image=ctk_img,
            width=width,
            height=height,
            fg_color="transparent",
            hover_color="#E2E8F0",
            corner_radius=14,
            border_width=0,
            command=command,
        )
        btn._ogk_img_ref = ctk_img  # giữ tham chiếu ảnh
        return btn

    def _show_notice_popup(self, notice: dict[str, Any]) -> None:
        import customtkinter as ctk

        if self._root is None:
            return
        win = ctk.CTkToplevel(self._root)
        win.title(str(notice.get("title", "Thông báo từ OGK")))
        win.geometry("500x300")
        win.configure(fg_color="#F8FAFC")
        win.attributes("-topmost", True)

        kind = str(notice.get("kind", ""))
        is_block = kind in {"blocked_app", "blocked_domain"}
        accent = PALETTE["danger_dark"] if is_block or kind in {"grace_started", "locked"} else PALETTE["teal_dark"]
        icon_name = "icon_alert_orange" if is_block else "icon_clock"

        hdr = ctk.CTkFrame(win, fg_color="#FFFFFF", corner_radius=16, border_width=1, border_color="#E2E8F0")
        hdr.pack(fill="x", padx=18, pady=(16, 10))
        ic = self._assets.get_icon(icon_name, 42)
        if ic is not None:
            cimg = ctk.CTkImage(light_image=ic, dark_image=ic, size=(42, 42))
            lbl_ic = ctk.CTkLabel(hdr, text="", image=cimg)
            lbl_ic._ogk_img_ref = cimg
            lbl_ic.pack(side="left", padx=(14, 10), pady=12)
        ctk.CTkLabel(
            hdr,
            text=str(notice.get("title", "Thông báo")),
            font=("Segoe UI", 16, "bold"),
            text_color=accent,
            wraplength=370,
            justify="left",
        ).pack(side="left", padx=(0, 14), pady=12)

        ctk.CTkLabel(
            win,
            text=str(notice.get("message_vi", "")),
            font=("Segoe UI", 13),
            text_color=PALETTE["text_dark"],
            wraplength=448,
            justify="left",
        ).pack(padx=22, pady=8, anchor="w")

        btn_row = ctk.CTkFrame(win, fg_color="transparent")
        btn_row.pack(pady=14)
        if notice.get("can_appeal"):
            target_type = str(notice.get("target_type") or "domain")
            subject = str(notice.get("subject") or "")
            self._make_ctk_sprite_button(
                btn_row,
                style="orange",
                width=235,
                height=46,
                text="Em nghĩ bị chặn nhầm (NT3)",
                icon_name="icon_alert_orange",
                font_size=13,
                command=lambda: (win.destroy(), self._open_appeal_dialog(target_type, subject)),
            ).pack(side="left", padx=6)

        self._make_ctk_sprite_button(
            btn_row,
            style="teal",
            width=155,
            height=46,
            text="Em đã hiểu",
            icon_name="icon_check_green",
            font_size=13,
            command=win.destroy,
        ).pack(side="left", padx=6)

    def _make_popup_header(
        self,
        parent: Any,
        *,
        style: str,
        width: int,
        height: int,
        title: str,
        icon_name: str,
    ) -> Any:
        import customtkinter as ctk

        hi = 2
        im = self._assets.render_popup_header_bar(
            style,
            width * hi,
            height * hi,
            title,
            icon_name=icon_name,
            font_size=16 * hi,
        )
        cimg = ctk.CTkImage(light_image=im, dark_image=im, size=(width, height))
        lbl = ctk.CTkLabel(parent, text="", image=cimg, width=width, height=height, fg_color="transparent")
        lbl._ogk_img_ref = cimg
        return lbl

    def _make_icon_input_box(
        self,
        parent: Any,
        *,
        width: int,
        height: int,
        icon_name: str,
        placeholder: str,
        border_color: str,
    ) -> tuple[Any, Any, Any]:
        """Khung ô nhập liệu bo góc viền mảnh nền trắng kèm icon 3D sắc nét bên trái."""
        import customtkinter as ctk

        box = ctk.CTkFrame(
            parent,
            width=width,
            height=height,
            corner_radius=14,
            fg_color="#FFFFFF",
            border_width=2,
            border_color=border_color,
        )
        box.pack_propagate(False)

        ic_lbl = ctk.CTkLabel(box, text="", width=28, height=28, fg_color="transparent")
        ic = self._assets.get_icon(icon_name, 48)
        if ic is not None:
            cimg = ctk.CTkImage(light_image=ic, dark_image=ic, size=(24, 24))
            ic_lbl.configure(image=cimg)
            ic_lbl._ogk_img_ref = cimg
        ic_lbl.pack(side="left", padx=(12, 4), pady=6)

        entry = ctk.CTkEntry(
            box,
            placeholder_text=placeholder,
            border_width=0,
            fg_color="#FFFFFF",
            text_color=PALETTE["text_dark"],
            placeholder_text_color="#94A3B8",
            font=("Segoe UI", 13),
            height=height - 10,
        )
        entry.pack(side="left", fill="both", expand=True, padx=(2, 12), pady=4)
        return box, ic_lbl, entry

    def _open_extra_time_dialog(self) -> None:
        import customtkinter as ctk
        from tkinter import messagebox

        win_w, win_h = 480, 540
        win = ctk.CTkToplevel(self._root)
        win.title("Xin thêm giờ — Gửi tới Ba/Mẹ")
        win.geometry(f"{win_w}x{win_h}")
        win.resizable(False, False)
        win.configure(fg_color=PALETTE["popup_blue_bg"])
        win.attributes("-topmost", True)

        # 1) Header bar bóng tông xanh dương ở đỉnh popup
        self._make_popup_header(
            win,
            style="blue",
            width=win_w,
            height=52,
            title="Xin thêm giờ — Gửi tới Ba/Mẹ",
            icon_name="icon_clock",
        ).pack(fill="x")

        body = ctk.CTkFrame(win, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=24, pady=(14, 16))

        # 2) Câu hỏi kèm icon đồng hồ dấu cộng [1,0]
        hdr = ctk.CTkFrame(body, fg_color="transparent")
        hdr.pack(fill="x", pady=(0, 10))
        ic = self._assets.get_icon("icon_clock_plus", 76)
        if ic is not None:
            cimg = ctk.CTkImage(light_image=ic, dark_image=ic, size=(38, 38))
            lic = ctk.CTkLabel(hdr, text="", image=cimg)
            lic._ogk_img_ref = cimg
            lic.pack(side="left", padx=(0, 10))
        ctk.CTkLabel(
            hdr,
            text="Em muốn xin thêm bao nhiêu phút?",
            font=("Segoe UI", 16, "bold"),
            text_color="#12305A",
            anchor="w",
        ).pack(side="left")

        # 3) Cụm nút Pill 2.5D tùy chỉnh (15 phút / 30 phút / 45 phút -> int 15/30/45)
        pill_minutes = _GlossyPillToggle(
            body,
            self._assets,
            style="blue",
            width=432,
            height=48,
            items=[
                ("15", "15 phút", None),
                ("30", "30 phút", None),
                ("45", "45 phút", None),
            ],
            initial_value="15",
            font_size=14,
        )
        pill_minutes.widget.pack(pady=(0, 12))

        # 4) 4 Thẻ Radio Card bấm trực tiếp (giữ đủ 4 mã lý do EXTRA_TIME_REASONS)
        ctk.CTkLabel(
            body,
            text="Chọn lý do gửi Ba/Mẹ:",
            font=("Segoe UI", 13, "bold"),
            text_color="#1E3A5F",
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        radio_items = [
            (code, label, EXTRA_TIME_REASON_ICONS.get(code, "icon_book_pencil"))
            for code, label in EXTRA_TIME_REASONS
        ]
        reason_cards = _GlossyRadioCardGroup(
            body,
            self._assets,
            style="blue",
            width=432,
            card_height=48,
            items=radio_items,
            initial_value=EXTRA_TIME_REASONS[0][0],
            font_size=13,
            gap_y=4,
        )
        reason_cards.frame.pack(pady=(0, 12))

        # 5) Ô nhập lời nhắn bo góc viền mảnh có icon Ghi chú & bút [1,2] bên trái
        note_box, _note_ic, note_entry = self._make_icon_input_box(
            body,
            width=432,
            height=44,
            icon_name="icon_note_pencil",
            placeholder="Lời nhắn ngắn cho Ba/Mẹ (không bắt buộc)",
            border_color="#C5DCF5",
        )
        note_box.pack(pady=(0, 14))

        def on_send() -> None:
            resp = self._controller.submit_extra_time(
                minutes=int(pill_minutes.value),
                reason_code=reason_cards.value,
                note=note_entry.get().strip(),
            )
            self._refresh_transparency_views()
            win.destroy()
            messagebox.showinfo("Đã gửi lời xin!", resp.get("message_vi", "Đã gửi tới Ba/Mẹ."))

        # 6) Nút gửi bóng bẩy 2.5D giữ nguyên phong cách đã hoàn thiện
        self._make_ctk_sprite_button(
            body,
            style="blue",
            width=230,
            height=50,
            text="Gửi tới Ba/Mẹ",
            icon_name="icon_clock_plus",
            font_size=15,
            command=on_send,
        ).pack(pady=(2, 0))

        # Lưu tham chiếu widget trên cửa sổ để hỗ trợ kiểm thử & tránh GC
        win._ogk_controls = (pill_minutes, reason_cards, note_entry)

    def _open_appeal_dialog(self, default_type: str, default_subject: str) -> None:
        import customtkinter as ctk
        from tkinter import messagebox

        win_w, win_h = 480, 476
        win = ctk.CTkToplevel(self._root)
        win.title("Báo trang / ứng dụng bị chặn nhầm (NT3)")
        win.geometry(f"{win_w}x{win_h}")
        win.resizable(False, False)
        win.configure(fg_color=PALETTE["popup_orange_bg"])
        win.attributes("-topmost", True)

        # 1) Header bar bóng tông cam ở đỉnh popup
        self._make_popup_header(
            win,
            style="orange",
            width=win_w,
            height=52,
            title="Báo mục bị chặn nhầm gửi Ba/Mẹ",
            icon_name="icon_alert_orange",
        ).pack(fill="x")

        body = ctk.CTkFrame(win, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=24, pady=(16, 16))

        init_type = "app" if default_type == "app" else "domain"

        # Khai báo trước để callback của pill đổi động icon & gợi ý của ô nhập liệu
        subj_ic_lbl_holder: list[Any] = []
        subj_entry_holder: list[Any] = []

        def on_type_changed(new_type: str) -> None:
            ic_key = "icon_app" if new_type == "app" else "icon_domain"
            if subj_ic_lbl_holder:
                ic_im = self._assets.get_icon(ic_key, 48)
                if ic_im is not None:
                    cimg = ctk.CTkImage(light_image=ic_im, dark_image=ic_im, size=(24, 24))
                    subj_ic_lbl_holder[0].configure(image=cimg)
                    subj_ic_lbl_holder[0]._ogk_img_ref = cimg
            if subj_entry_holder and not subj_entry_holder[0].get().strip():
                ph = (
                    "Tên ứng dụng (vd: scratch.exe, paint.exe)"
                    if new_type == "app"
                    else "Tên miền (vd: wikipedia.org) hoặc tên app (vd: scratch.exe)"
                )
                subj_entry_holder[0].configure(placeholder_text=ph)

        # 2) Cụm nút Pill 2.5D tông cam: Trang web (Domain) [0,0] | Ứng dụng (App) [0,1]
        pill_type = _GlossyPillToggle(
            body,
            self._assets,
            style="orange",
            width=432,
            height=50,
            items=[
                ("domain", "Trang web (Domain)", "icon_domain"),
                ("app", "Ứng dụng (App)", "icon_app"),
            ],
            initial_value=init_type,
            font_size=14,
            on_change=on_type_changed,
        )
        pill_type.widget.pack(pady=(0, 14))

        # 3) Ô nhập tên miền / tên app có icon bên trái đổi động theo domain / app
        subj_box, subj_ic_lbl, subj_entry = self._make_icon_input_box(
            body,
            width=432,
            height=46,
            icon_name="icon_app" if init_type == "app" else "icon_domain",
            placeholder="Tên miền (vd: wikipedia.org) hoặc tên app (vd: scratch.exe)",
            border_color="#E8CFAF",
        )
        subj_ic_lbl_holder.append(subj_ic_lbl)
        subj_entry_holder.append(subj_entry)
        if default_subject:
            subj_entry.insert(0, default_subject)
        subj_box.pack(pady=(0, 14))

        # 4) 3 Thẻ Radio Card bấm trực tiếp tông cam (giữ đủ 3 mã lý do APPEAL_REASONS)
        ctk.CTkLabel(
            body,
            text="Chọn lý do gửi Ba/Mẹ:",
            font=("Segoe UI", 13, "bold"),
            text_color="#5C2D00",
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        appeal_items = [
            (code, label, APPEAL_REASON_ICONS.get(code, "icon_book_pencil"))
            for code, label in APPEAL_REASONS
        ]
        appeal_cards = _GlossyRadioCardGroup(
            body,
            self._assets,
            style="orange",
            width=432,
            card_height=52,
            items=appeal_items,
            initial_value=APPEAL_REASONS[0][0],
            font_size=13,
            gap_y=6,
        )
        appeal_cards.frame.pack(pady=(0, 16))

        def on_submit() -> None:
            subj = subj_entry.get().strip()
            if not subj:
                messagebox.showwarning("Thiếu thông tin", "Em nhập tên trang web hoặc ứng dụng nhé!")
                return
            resp = self._controller.submit_appeal(
                target_type=pill_type.value,
                subject=subj,
                reason_code=appeal_cards.value,
            )
            self._refresh_transparency_views()
            win.destroy()
            messagebox.showinfo("Đã gửi góp ý!", resp.get("message_vi", "Đã gửi tới Ba/Mẹ."))

        # 5) Nút gửi bóng bẩy 2.5D cam
        self._make_ctk_sprite_button(
            body,
            style="orange",
            width=242,
            height=50,
            text="Gửi Ba/Mẹ xem xét",
            icon_name="icon_alert_orange",
            font_size=15,
            command=on_submit,
        ).pack(pady=(2, 0))

        win._ogk_controls = (pill_type, appeal_cards, subj_entry)

    def _open_uninstall_dialog(self) -> None:
        """Popup: Gỡ cài đặt hợp pháp (Dành cho Phụ huynh — F4) dùng Icon [1,2] & Nút Đỏ bóng bẩy."""
        import customtkinter as ctk
        from tkinter import messagebox

        win = ctk.CTkToplevel(self._root)
        win.title("Gỡ cài đặt hợp pháp (Dành cho Phụ huynh — F4)")
        win.geometry("470x315")
        win.configure(fg_color="#F8FAFC")
        win.attributes("-topmost", True)

        hdr = ctk.CTkFrame(win, fg_color="transparent")
        hdr.pack(pady=(18, 6))
        ic = self._assets.get_icon("icon_gear_lock", 76)
        if ic is not None:
            cimg = ctk.CTkImage(light_image=ic, dark_image=ic, size=(38, 38))
            lic = ctk.CTkLabel(hdr, text="", image=cimg)
            lic._ogk_img_ref = cimg
            lic.pack(side="left", padx=(0, 10))
        ctk.CTkLabel(
            hdr,
            text="Gỡ cài đặt hợp pháp (Ba/Mẹ)",
            font=("Segoe UI", 16, "bold"),
            text_color=PALETTE["text_dark"],
        ).pack(side="left")

        ctk.CTkLabel(
            win,
            text="Nhập mật khẩu tài khoản Phụ huynh để gỡ cài đặt OGK\n(Thao tác này sẽ được ghi vào nhật ký kiểm toán).",
            font=("Segoe UI", 12),
            text_color=PALETTE["text_muted"],
            justify="center",
        ).pack(pady=(2, 12))

        pwd_entry = ctk.CTkEntry(
            win,
            placeholder_text="Mật khẩu phụ huynh",
            show="*",
            width=370,
            height=44,
            corner_radius=14,
            fg_color="#FFFFFF",
            border_width=2,
            border_color="#CBD5E1",
            font=("Segoe UI", 13),
        )
        pwd_entry.pack(pady=6)
        reason_entry = ctk.CTkEntry(
            win,
            placeholder_text="Lý do gỡ (tùy chọn)",
            width=370,
            height=44,
            corner_radius=14,
            fg_color="#FFFFFF",
            border_width=2,
            border_color="#CBD5E1",
            font=("Segoe UI", 13),
        )
        reason_entry.pack(pady=6)

        def on_confirm() -> None:
            ok, msg = self._controller.submit_uninstall(
                parent_password=pwd_entry.get(),
                reason=reason_entry.get().strip(),
            )
            self._refresh_transparency_views()
            if ok:
                messagebox.showinfo("Xác thực thành công", msg)
                win.destroy()
            else:
                messagebox.showerror("Chưa xác thực được", msg)

        self._make_ctk_sprite_button(
            win,
            style="red",
            width=250,
            height=52,
            text="Xác nhận gỡ cài đặt",
            icon_name=None,
            font_size=15,
            command=on_confirm,
        ).pack(pady=14)

    # --- Các nút mô phỏng nhanh chỉ hoạt động khi chạy `--demo` ---

    def _demo_trigger_block_app(self) -> None:
        if self._demo_server is None:
            return
        from agent.os_tray.app_controller import AppBlockNotice

        self._demo_server.publish_app_block(
            AppBlockNotice(
                ts="2026-12-20T09:00:00Z",
                target_type="app",
                subject="game_demo.exe",
                matched_rule_name="game_demo.exe",
                matched_by="sha256",
                category="gaming",
                reason="Trong giờ học buổi tối, bố mẹ tạm khóa trò chơi để con hoàn thành bài tập.",
                set_by="Mẹ Lan",
                policy_id="pol-demo-001",
            )
        )

    def _demo_trigger_eye_rest(self) -> None:
        if self._demo_server is None:
            return
        from agent.os_tray.time_enforcer import TimeNotice

        self._demo_server.publish_time_notice(
            TimeNotice(
                kind="eye_rest_20_20_20",
                message_vi="Em đã nhìn màn hình 20 phút rồi! Hãy nhìn xa 6 mét trong 20 giây để bảo vệ mắt nhé.",
                remaining_sec=3600,
                reason="Quy tắc nghỉ mắt 20-20-20 cho học sinh tiểu học",
                set_by="OGK Đồng hành",
                ts="2026-12-20T09:20:00Z",
            )
        )

    def _demo_trigger_add_15m(self) -> None:
        if self._demo_enforcer is None:
            return
        self._demo_enforcer.apply_urgent_command(
            {"cmd_type": UrgentCommandType.ADD_TIME_15M.value, "issued_by": "Mẹ Lan"}
        )


def run_demo_mode() -> None:
    """Khởi chạy nhanh toàn bộ chuỗi TimeEnforcer + IpcBridge + Tray UI trên laptop (`OGK_DEV_MODE=1`)."""
    cfg = AgentConfig.from_env()
    mock_path = Path(__file__).resolve().parents[1] / "shared" / "mock_policy.json"
    raw = json.loads(mock_path.read_text(encoding="utf-8"))
    policy = PolicyPayload(**raw["payload"])

    enforcer = TimeEnforcer(policy, device_id="dev-demo-win", config=cfg)

    def demo_verify_uninstall(pwd: str) -> tuple[bool, str]:
        if pwd == "DongHanhCungCon#2026":
            return True, "Đã xác thực mật khẩu phụ huynh (Demo) và ghi sự kiện gỡ cài đặt."
        return False, "Mật khẩu chưa đúng (mật khẩu demo: DongHanhCungCon#2026)."

    with IpcBridgeServer(
        config=cfg,
        port=0,
        device_id="dev-demo-win",
        time_enforcer=enforcer,
        uninstall_verifier=demo_verify_uninstall,
    ) as server:
        enforcer.set_notice_callback(server.publish_time_notice)
        server.set_audit_records([
            AuditRecordView(
                ts="2026-12-20T07:00:00Z",
                actor="Mẹ Lan",
                action="Cập nhật hạn mức ngày thường",
                old_value="60 phút",
                new_value="90 phút",
            ),
            AuditRecordView(
                ts="2026-12-20T07:10:00Z",
                actor="Bố Minh",
                action="Mở danh mục Giáo dục (NT6)",
                old_value="",
                new_value="wikipedia.org, moet.gov.vn",
            ),
        ])
        with IpcBridgeClient(base_url=server.base_url, token=server.token) as client:
            controller = TrayUiController(client)
            app = OgkTrayApplication(
                controller,
                demo_server=server,
                demo_enforcer=enforcer,
                start_visible=True,
            )
            app.run()


def main() -> None:
    from agent.os_tray.win_service import load_dotenv_file

    load_dotenv_file()
    parser = argparse.ArgumentParser(description="OGK Transparent Child Tray UI (NT1-NT6)")
    parser.add_argument("--demo", action="store_true", help="Chạy chế độ demo trực quan độc lập (không nối Server)")
    parser.add_argument("--show", action="store_true", help="Mở sẵn cửa sổ ngay khi khởi động")
    args = parser.parse_args()

    if args.demo:
        run_demo_mode()
        return

    cfg = AgentConfig.from_env()
    try:
        client = IpcBridgeClient.from_config(cfg)
    except FileNotFoundError:
        raise SystemExit(
            f"Chưa thấy tệp IPC token tại {cfg.data_dir / 'ipc.token'}.\n"
            "Hãy chạy dịch vụ OGK-Agent trước ở một cửa sổ PowerShell khác:\n"
            "    python -m agent.os_tray.win_service --console --enroll-code <MA_8_KY_TU>"
        )
    with client:
        controller = TrayUiController(client)
        app = OgkTrayApplication(controller, start_visible=args.show)
        app.run()


if __name__ == "__main__":
    main()
