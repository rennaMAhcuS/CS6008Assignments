// Attack 0 impact plot: peak memory and processing time vs forged counter gap.
// Data measured live against the lab (docker stats, single forged frame).
#set page(width: 17cm, height: 8.2cm, margin: (left: 1.5cm, right: 0.6cm, top: 0.6cm, bottom: 0.6cm))
#set text(font: "DejaVu Sans", size: 8pt)

// (n_millions, peak_MiB, seconds)
#let data = (
  (0.25, 85.3, 1), (1.0, 287.8, 1), (2.0, 582.0, 2),
  (4.0, 1101.8, 6), (8.0, 2165.8, 11), (16.0, 4335.6, 23),
)
#let W = 6.4cm
#let H = 5.0cm
#let xmax = 16.0
#let mapx(x) = W * (x / xmax)

#let panel(title, ymax, yval, ycol, yunit) = {
  box(width: W, height: H + 1.4cm)[
    #place(top + left, dy: 0cm)[#text(weight: "bold", size: 8.5pt)[#title]]
    #place(top + left, dy: 0.9cm)[
      #box(width: W, height: H, stroke: (left: 0.6pt, bottom: 0.6pt))[
        // gridlines + y labels (4 divisions)
        #for i in range(0, 5) {
          let gy = H - H * (i / 4)
          place(top + left, dy: gy, line(start: (0cm, 0cm), end: (W, 0cm),
            stroke: 0.25pt + luma(210)))
          place(top + left, dx: -1.15cm, dy: gy - 0.18cm,
            text(size: 6.5pt, fill: luma(90))[#calc.round(ymax * i / 4, digits: 0)])
        }
        // polyline
        #for i in range(0, data.len() - 1) {
          let a = data.at(i)
          let b = data.at(i + 1)
          let ax = mapx(a.at(0))
          let ay = H - H * (yval(a) / ymax)
          let bx = mapx(b.at(0))
          let by = H - H * (yval(b) / ymax)
          place(top + left, line(start: (ax, ay), end: (bx, by),
            stroke: 1.4pt + ycol))
        }
        // points
        #for p in data {
          let px = mapx(p.at(0))
          let py = H - H * (yval(p) / ymax)
          place(top + left, dx: px - 1.3pt, dy: py - 1.3pt,
            circle(radius: 1.3pt, fill: ycol, stroke: none))
        }
      ]
    ]
    // x axis labels
    #place(top + left, dy: H + 0.95cm)[
      #for x in (0, 4, 8, 12, 16) {
        place(top + left, dx: mapx(x) - 0.2cm, text(size: 6.5pt, fill: luma(90))[#x])
      }
    ]
    #place(top + left, dy: H + 1.3cm, dx: W/2 - 2cm)[
      #text(size: 7pt)[forged counter gap n (millions)]]
    #place(top + left, dy: 0.45cm, dx: -1.35cm)[#text(size: 7pt, fill: ycol)[#yunit]]
  ]
}

#grid(columns: (1fr, 1fr), column-gutter: 1.6cm,
  panel("Peak client memory vs counter gap", 4500.0, p => p.at(1),
        rgb("#b00020"), "MiB"),
  panel("Processing time vs counter gap", 24.0, p => p.at(2),
        rgb("#1f5fd6"), "sec"),
)
