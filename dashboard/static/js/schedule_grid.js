/**
 * Lưới lịch tuần 7×48 (mỗi ô = 30 phút).
 * Xanh teal = true (cho phép), xám = false (khóa).
 * Hỗ trợ nhấn giữ + kéo trên chuột PC và màn hình cảm ứng (Pointer Events).
 */
(function (global) {
  "use strict";

  var DAY_LABELS = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"];
  var SLOTS_PER_DAY = 48;

  function normalizeMatrix(raw) {
    var matrix = [];
    for (var d = 0; d < 7; d++) {
      var row = [];
      var src = Array.isArray(raw) && Array.isArray(raw[d]) ? raw[d] : null;
      for (var s = 0; s < SLOTS_PER_DAY; s++) {
        row.push(src ? Boolean(src[s]) : true);
      }
      matrix.push(row);
    }
    return matrix;
  }

  function formatSlotLabel(slot) {
    var hour = Math.floor(slot / 2);
    var minute = slot % 2 === 0 ? "00" : "30";
    return String(hour).padStart(2, "0") + ":" + minute;
  }

  function initScheduleGrid(containerId, hiddenInputId, initialMatrix) {
    var container = document.getElementById(containerId);
    var hiddenInput = document.getElementById(hiddenInputId);
    if (!container || !hiddenInput) {
      return null;
    }

    var state = normalizeMatrix(initialMatrix);
    var cellRefs = [];
    var isPainting = false;
    var paintValue = true;

    function serializeGrid() {
      hiddenInput.value = JSON.stringify(state);
    }

    function applyCellStyle(cell, allowed, dayIdx, slotIdx) {
      cell.classList.toggle("schedule-cell-allow", allowed);
      cell.classList.toggle("schedule-cell-block", !allowed);
      cell.setAttribute("aria-pressed", allowed ? "true" : "false");
      cell.setAttribute(
        "title",
        DAY_LABELS[dayIdx] + " " + formatSlotLabel(slotIdx) + " — " + (allowed ? "Cho phép" : "Khóa")
      );
    }

    function setCell(dayIdx, slotIdx, value) {
      if (state[dayIdx][slotIdx] === value) {
        return;
      }
      state[dayIdx][slotIdx] = value;
      applyCellStyle(cellRefs[dayIdx][slotIdx], value, dayIdx, slotIdx);
      serializeGrid();
    }

    function refreshAll() {
      for (var d = 0; d < 7; d++) {
        for (var s = 0; s < SLOTS_PER_DAY; s++) {
          applyCellStyle(cellRefs[d][s], state[d][s], d, s);
        }
      }
      serializeGrid();
    }

    function createPresetButton(label, handler) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = label;
      btn.className =
        "px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-teal-50 hover:border-teal-500 hover:text-teal-800 transition";
      btn.addEventListener("click", function () {
        handler();
        refreshAll();
      });
      return btn;
    }

    container.innerHTML = "";

    var toolbar = document.createElement("div");
    toolbar.className = "flex flex-wrap items-center gap-2 mb-3";
    toolbar.appendChild(
      createPresetButton("Cho phép 07:00–21:00", function () {
        for (var d = 0; d < 7; d++) {
          for (var s = 0; s < SLOTS_PER_DAY; s++) {
            state[d][s] = s >= 14 && s < 42;
          }
        }
      })
    );
    toolbar.appendChild(
      createPresetButton("Khóa giờ ngủ 21:30–06:30", function () {
        for (var d = 0; d < 7; d++) {
          for (var s = 0; s < SLOTS_PER_DAY; s++) {
            if (s >= 43 || s < 13) {
              state[d][s] = false;
            }
          }
        }
      })
    );
    toolbar.appendChild(
      createPresetButton("Cho phép tất cả", function () {
        for (var d = 0; d < 7; d++) {
          for (var s = 0; s < SLOTS_PER_DAY; s++) {
            state[d][s] = true;
          }
        }
      })
    );
    container.appendChild(toolbar);

    var scrollWrap = document.createElement("div");
    scrollWrap.className = "schedule-scroll pb-2";

    var table = document.createElement("table");
    table.className = "schedule-grid-table";

    var thead = document.createElement("thead");
    var headerRow = document.createElement("tr");
    var cornerTh = document.createElement("th");
    cornerTh.className = "schedule-day-label text-xs font-semibold text-slate-500 pr-2 text-left";
    cornerTh.textContent = "Ngày";
    headerRow.appendChild(cornerTh);

    for (var slot = 0; slot < SLOTS_PER_DAY; slot += 6) {
      var th = document.createElement("th");
      th.colSpan = 6;
      th.className = "text-[11px] font-medium text-slate-500 text-left pb-1";
      th.textContent = formatSlotLabel(slot);
      headerRow.appendChild(th);
    }
    thead.appendChild(headerRow);
    table.appendChild(thead);

    var tbody = document.createElement("tbody");
    for (var d = 0; d < 7; d++) {
      cellRefs[d] = [];
      var tr = document.createElement("tr");

      var labelTd = document.createElement("td");
      labelTd.className = "schedule-day-label text-xs font-semibold text-slate-700 pr-2 whitespace-nowrap";
      labelTd.textContent = DAY_LABELS[d];
      tr.appendChild(labelTd);

      for (var s = 0; s < SLOTS_PER_DAY; s++) {
        var td = document.createElement("td");
        var cell = document.createElement("div");
        cell.className = "schedule-cell";
        cell.dataset.day = String(d);
        cell.dataset.slot = String(s);
        cell.setAttribute("role", "button");
        cell.setAttribute("tabindex", "0");
        applyCellStyle(cell, state[d][s], d, s);

        (function (dayIdx, slotIdx, el) {
          el.addEventListener("pointerdown", function (evt) {
            evt.preventDefault();
            isPainting = true;
            paintValue = !state[dayIdx][slotIdx];
            setCell(dayIdx, slotIdx, paintValue);
          });
          el.addEventListener("pointerenter", function () {
            if (!isPainting) {
              return;
            }
            setCell(dayIdx, slotIdx, paintValue);
          });
          el.addEventListener("keydown", function (evt) {
            if (evt.key === " " || evt.key === "Enter") {
              evt.preventDefault();
              setCell(dayIdx, slotIdx, !state[dayIdx][slotIdx]);
            }
          });
        })(d, s, cell);

        td.appendChild(cell);
        tr.appendChild(td);
        cellRefs[d][s] = cell;
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);

    // Hỗ trợ kéo tay trên màn hình cảm ứng (mobile) khi ngón tay di chuyển qua ô khác.
    table.addEventListener("pointermove", function (evt) {
      if (!isPainting || evt.pointerType === "mouse") {
        return;
      }
      var target = document.elementFromPoint(evt.clientX, evt.clientY);
      if (target && target.classList && target.classList.contains("schedule-cell")) {
        var dayIdx = Number(target.dataset.day);
        var slotIdx = Number(target.dataset.slot);
        if (!Number.isNaN(dayIdx) && !Number.isNaN(slotIdx)) {
          setCell(dayIdx, slotIdx, paintValue);
        }
      }
    });

    function stopPainting() {
      isPainting = false;
    }
    window.addEventListener("pointerup", stopPainting);
    window.addEventListener("pointercancel", stopPainting);

    scrollWrap.appendChild(table);
    container.appendChild(scrollWrap);
    serializeGrid();

    return {
      getState: function () {
        return state;
      },
      serializeGrid: serializeGrid,
    };
  }

  global.initScheduleGrid = initScheduleGrid;
})(window);
