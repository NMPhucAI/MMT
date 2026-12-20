/**
 * Vẽ biểu đồ cột thời lượng sử dụng 7 ngày bằng Chart.js.
 */
(function (global) {
  "use strict";

  var chartInstances = {};

  function renderUsageChart(canvasId, labels, minutes) {
    var canvas = document.getElementById(canvasId);
    if (!canvas || typeof global.Chart === "undefined") {
      return null;
    }

    if (chartInstances[canvasId]) {
      chartInstances[canvasId].destroy();
    }

    var safeLabels = Array.isArray(labels) ? labels : [];
    var safeMinutes = Array.isArray(minutes) ? minutes : [];

    var ctx = canvas.getContext("2d");
    var chart = new global.Chart(ctx, {
      type: "bar",
      data: {
        labels: safeLabels,
        datasets: [
          {
            label: "Thời gian sử dụng (phút)",
            data: safeMinutes,
            backgroundColor: "rgba(13, 148, 136, 0.85)",
            hoverBackgroundColor: "rgba(15, 118, 110, 1)",
            borderRadius: 6,
            maxBarThickness: 42,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            display: false,
          },
          tooltip: {
            callbacks: {
              label: function (context) {
                var val = context.parsed && typeof context.parsed.y === "number" ? context.parsed.y : 0;
                return val + " phút";
              },
            },
          },
        },
        scales: {
          x: {
            grid: {
              display: false,
            },
          },
          y: {
            beginAtZero: true,
            ticks: {
              callback: function (value) {
                return value + " ph";
              },
            },
          },
        },
      },
    });

    chartInstances[canvasId] = chart;
    return chart;
  }

  global.renderUsageChart = renderUsageChart;
})(window);
