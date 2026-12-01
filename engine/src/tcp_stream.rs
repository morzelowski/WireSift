//! Bounded assembly of captured TCP payloads within one direction and connection epoch.

const HALF_SPACE: u32 = 1 << 31;
pub const MAX_SPAN_BYTES: u32 = 256 * 1024;
pub const MAX_SEGMENTS: usize = 4096;
const MAX_WORK_BYTES: usize = 8 * 1024 * 1024;
const MAX_OUTPUT_SPANS: usize = 8192;

/// One archived packet. The caller has already selected its connection epoch and direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Segment<'a> {
    pub frame: u64,
    pub sequence: u32,
    pub syn: bool,
    pub fin: bool,
    pub declared_payload_len: u32,
    /// The recorded prefix of the declared payload.
    pub captured_payload: &'a [u8],
}

#[derive(Debug, Eq, PartialEq)]
pub enum AssembleError {
    SpanLimit,
    SegmentLimit,
    WorkLimit,
    OutputLimit,
    DuplicateFrame(u64),
    InvalidCapturedLength(u64),
    SequenceRange(u64),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Assembly {
    /// Nonempty, disjoint spans partition the shown prefix of the observed extent.
    pub spans: Vec<Span>,
    /// The furthest exclusive payload bound declared by archived data or FIN.
    pub observed_extent: u32,
    /// The output prefix ends at the caller's span limit, before the observed extent.
    pub policy_limited: bool,
    pub fin: Fin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fin {
    /// The observed extent does not establish a final payload length.
    Unobserved,
    /// One consistent declared end, which can fall beyond the shown prefix.
    Declared { offset: u32, frame: u64 },
    /// Different declared ends, or payload declared beyond an observed FIN.
    Conflicting,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Span {
    pub start: u32,
    pub end: u32,
    pub kind: SpanKind,
}

#[derive(Debug, Eq, PartialEq)]
pub enum SpanKind {
    /// The supplied packets contain no payload declaration at these offsets.
    Missing,
    /// An archived packet declares these bytes but the archive contains no copy.
    Truncated { frame: u64 },
    /// The captured bytes agree. The frame is the first recorded witness.
    Known { frame: u64, bytes: Vec<u8> },
    /// Two recorded witnesses disagree. The output supplies no chosen bytes.
    Conflict { first_frame: u64, other_frame: u64 },
}

/// Assemble a prefix relative to the first expected payload sequence number.
///
/// The caller selects the epoch and direction, supplies a unique frame number per
/// packet, and gives an anchor at or before the payload or FIN after SYN consumption.
/// Payload and FIN offsets must be strictly within the forward half of the 32-bit
/// space. Frames with no payload or FIN do not describe the extent. The span limit
/// clips output. An exceeded work or output budget returns an error.
pub fn assemble(
    anchor: u32,
    segments: &[Segment<'_>],
    max_span: u32,
) -> Result<Assembly, AssembleError> {
    if max_span > MAX_SPAN_BYTES {
        return Err(AssembleError::SpanLimit);
    }
    if segments.len() > MAX_SEGMENTS {
        return Err(AssembleError::SegmentLimit);
    }

    let mut ordered: Vec<_> = segments.iter().collect();
    ordered.sort_unstable_by_key(|segment| segment.frame);
    if let Some(pair) = ordered
        .windows(2)
        .find(|pair| pair[0].frame == pair[1].frame)
    {
        return Err(AssembleError::DuplicateFrame(pair[0].frame));
    }

    let mut fin = Fin::Unobserved;
    let mut observed_extent = 0;
    let mut cells = Vec::new();
    let mut work = 0;
    for segment in ordered {
        if segment.captured_payload.len() > segment.declared_payload_len as usize {
            return Err(AssembleError::InvalidCapturedLength(segment.frame));
        }
        if segment.declared_payload_len == 0 && !segment.fin {
            continue;
        }
        let (start, end) = payload_offsets(anchor, segment)?;
        if segment.fin {
            fin = match fin {
                Fin::Unobserved => Fin::Declared {
                    offset: end,
                    frame: segment.frame,
                },
                Fin::Declared { offset, .. } if offset == end => fin,
                _ => Fin::Conflicting,
            };
        }
        observed_extent = observed_extent.max(end);

        let first = start.min(max_span) as usize;
        let last = end.min(max_span) as usize;
        if first == last {
            continue;
        }
        work += last - first;
        if work > MAX_WORK_BYTES {
            return Err(AssembleError::WorkLimit);
        }
        if cells.len() < last {
            cells.resize(last, Cell::Missing);
        }
        for (index, cell) in cells[first..last].iter_mut().enumerate() {
            cell.observe(segment.captured_payload.get(index).copied(), segment.frame);
        }
    }
    if let Fin::Declared { offset, .. } = fin
        && observed_extent > offset
    {
        fin = Fin::Conflicting;
    }
    cells.resize(observed_extent.min(max_span) as usize, Cell::Missing);

    Ok(Assembly {
        spans: collect_spans(&cells)?,
        observed_extent,
        policy_limited: observed_extent > max_span,
        fin,
    })
}

fn payload_offsets(anchor: u32, segment: &Segment<'_>) -> Result<(u32, u32), AssembleError> {
    let start = segment
        .sequence
        .wrapping_add(u32::from(segment.syn))
        .wrapping_sub(anchor);
    let end = start
        .checked_add(segment.declared_payload_len)
        .filter(|end| *end < HALF_SPACE - u32::from(segment.fin))
        .ok_or(AssembleError::SequenceRange(segment.frame))?;
    Ok((start, end))
}

#[derive(Clone, Copy)]
enum Cell {
    Missing,
    Truncated(u64),
    Known { frame: u64, byte: u8 },
    Conflict { first_frame: u64, other_frame: u64 },
}

impl Cell {
    fn observe(&mut self, observed: Option<u8>, frame: u64) {
        match (*self, observed) {
            (Self::Missing, None) => *self = Self::Truncated(frame),
            (Self::Missing | Self::Truncated(_), Some(byte)) => *self = Self::Known { frame, byte },
            (
                Self::Known {
                    frame: first_frame,
                    byte,
                },
                Some(other),
            ) if byte != other => {
                *self = Self::Conflict {
                    first_frame,
                    other_frame: frame,
                };
            }
            _ => {}
        }
    }

    fn same_span(self, next: Self) -> bool {
        match (self, next) {
            (Self::Missing, Self::Missing) => true,
            (Self::Truncated(left), Self::Truncated(right))
            | (Self::Known { frame: left, .. }, Self::Known { frame: right, .. }) => left == right,
            (
                Self::Conflict {
                    first_frame,
                    other_frame,
                },
                Self::Conflict {
                    first_frame: next_first,
                    other_frame: next_other,
                },
            ) => first_frame == next_first && other_frame == next_other,
            _ => false,
        }
    }
}

fn collect_spans(cells: &[Cell]) -> Result<Vec<Span>, AssembleError> {
    let mut spans = Vec::new();
    let mut start = 0;
    while let Some(&first) = cells.get(start) {
        if spans.len() == MAX_OUTPUT_SPANS {
            return Err(AssembleError::OutputLimit);
        }
        let end = start
            + cells[start..]
                .iter()
                .take_while(|cell| first.same_span(**cell))
                .count();
        let kind = match first {
            Cell::Missing => SpanKind::Missing,
            Cell::Truncated(frame) => SpanKind::Truncated { frame },
            Cell::Known { frame, .. } => SpanKind::Known {
                frame,
                bytes: cells[start..end]
                    .iter()
                    .map(|cell| match cell {
                        Cell::Known { byte, .. } => *byte,
                        _ => unreachable!("only consecutive known bytes with the same witness"),
                    })
                    .collect(),
            },
            Cell::Conflict {
                first_frame,
                other_frame,
            } => SpanKind::Conflict {
                first_frame,
                other_frame,
            },
        };
        spans.push(Span {
            start: start as u32,
            end: end as u32,
            kind,
        });
        start = end;
    }
    Ok(spans)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed(frame: u64, sequence: u32, captured_payload: &[u8]) -> Segment<'_> {
        Segment {
            frame,
            sequence,
            syn: false,
            fin: false,
            declared_payload_len: captured_payload.len() as u32,
            captured_payload,
        }
    }

    fn known(start: u32, frame: u64, bytes: &[u8]) -> Span {
        Span {
            start,
            end: start + bytes.len() as u32,
            kind: SpanKind::Known {
                frame,
                bytes: bytes.to_vec(),
            },
        }
    }

    #[test]
    fn syn_payload_wraps_and_fin_bounds_the_payload() {
        let anchor = u32::MAX;
        let segments = [
            Segment {
                syn: true,
                ..observed(1, anchor - 1, b"ab")
            },
            Segment {
                fin: true,
                ..observed(2, 1, b"c")
            },
            Segment {
                fin: true,
                ..observed(3, 2, b"")
            },
        ];
        let result = assemble(anchor, &segments, 20).unwrap();
        assert_eq!(result.spans, [known(0, 1, b"ab"), known(2, 2, b"c")]);
        assert_eq!(result.observed_extent, 3);
        assert_eq!(
            result.fin,
            Fin::Declared {
                offset: 3,
                frame: 2
            }
        );
        assert!(!result.policy_limited);
    }

    #[test]
    fn payload_free_controls_do_not_define_sequence_bounds() {
        let syn = Segment {
            syn: true,
            ..observed(1, 100, b"")
        };
        let keepalive = observed(2, 100, b"");
        let payload = observed(3, 101, b"ab");
        let unrelated_control = observed(4, 101 + HALF_SPACE, b"");
        let result = assemble(101, &[syn, keepalive, payload, unrelated_control], 20).unwrap();
        assert_eq!(result.spans, [known(0, 3, b"ab")]);
        assert_eq!(result.observed_extent, 2);
        assert_eq!(result.fin, Fin::Unobserved);
        assert!(!result.policy_limited);

        let malformed = Segment {
            declared_payload_len: 0,
            ..observed(5, 100, b"invalid")
        };
        assert_eq!(
            assemble(101, &[malformed], 20),
            Err(AssembleError::InvalidCapturedLength(5)),
        );
    }

    #[test]
    fn exact_retransmission_and_consistent_partial_overlap_keep_the_first_witness() {
        let mut segments = [
            observed(3, 102, b"cde"),
            observed(2, 100, b"abc"),
            observed(1, 100, b"abc"),
        ];
        let result = assemble(100, &segments, 20).unwrap();
        assert_eq!(result.spans, [known(0, 1, b"abc"), known(3, 3, b"de")]);
        segments.reverse();
        assert_eq!(assemble(100, &segments, 20).unwrap(), result);
    }

    #[test]
    fn conflicting_overlaps_keep_witnesses_without_selecting_bytes() {
        let first = observed(1, 100, b"abcde");
        let conflict = observed(2, 102, b"Xde");
        let agrees_with_first = observed(3, 102, b"cde");
        let another_conflict = observed(4, 102, b"Zde");
        let result = assemble(
            100,
            &[first, conflict, agrees_with_first, another_conflict],
            20,
        )
        .unwrap();
        assert_eq!(
            result.spans,
            [
                known(0, 1, b"ab"),
                Span {
                    start: 2,
                    end: 3,
                    kind: SpanKind::Conflict {
                        first_frame: 1,
                        other_frame: 2
                    },
                },
                known(3, 1, b"de"),
            ]
        );
        assert_eq!(
            assemble(
                100,
                &[another_conflict, agrees_with_first, conflict, first],
                20
            )
            .unwrap(),
            result
        );
    }

    #[test]
    fn later_copies_fill_truncated_observations_without_erasing_provenance() {
        let truncated = Segment {
            declared_payload_len: 6,
            ..observed(1, 100, b"ab")
        };
        let still_truncated = Segment {
            declared_payload_len: 4,
            ..observed(2, 102, b"c")
        };
        let result = assemble(100, &[truncated, still_truncated], 20).unwrap();
        assert_eq!(
            result.spans,
            [
                known(0, 1, b"ab"),
                known(2, 2, b"c"),
                Span {
                    start: 3,
                    end: 6,
                    kind: SpanKind::Truncated { frame: 1 }
                },
            ]
        );

        let restored = observed(3, 100, b"abcdef");
        let result = assemble(100, &[truncated, restored, still_truncated], 20).unwrap();
        assert_eq!(
            result.spans,
            [known(0, 1, b"ab"), known(2, 2, b"c"), known(3, 3, b"def")]
        );
    }

    #[test]
    fn holes_persist_and_the_tail_remains_unobserved_without_fin() {
        let segments = [
            observed(1, 102, b"ab"),
            Segment {
                declared_payload_len: 3,
                ..observed(2, 105, b"c")
            },
            observed(3, 115, b""),
        ];
        let result = assemble(100, &segments, 20).unwrap();
        assert_eq!(
            result.spans,
            [
                Span {
                    start: 0,
                    end: 2,
                    kind: SpanKind::Missing
                },
                known(2, 1, b"ab"),
                Span {
                    start: 4,
                    end: 5,
                    kind: SpanKind::Missing
                },
                known(5, 2, b"c"),
                Span {
                    start: 6,
                    end: 8,
                    kind: SpanKind::Truncated { frame: 2 }
                },
            ]
        );
        assert_eq!(result.observed_extent, 8);
        assert_eq!(result.fin, Fin::Unobserved);
    }

    #[test]
    fn fin_evidence_and_policy_bounds_are_independent() {
        let segments = [
            observed(1, 101, b"abcd"),
            Segment {
                fin: true,
                ..observed(2, 107, b"")
            },
        ];
        let result = assemble(100, &segments, 3).unwrap();
        assert_eq!(
            result.spans,
            [
                Span {
                    start: 0,
                    end: 1,
                    kind: SpanKind::Missing
                },
                known(1, 1, b"ab")
            ]
        );
        assert_eq!(result.observed_extent, 7);
        assert!(result.policy_limited);
        assert_eq!(
            result.fin,
            Fin::Declared {
                offset: 7,
                frame: 2
            }
        );

        let result = assemble(100, &segments, 20).unwrap();
        assert_eq!(
            result.spans[2],
            Span {
                start: 5,
                end: 7,
                kind: SpanKind::Missing
            }
        );
        assert!(!result.policy_limited);
    }

    #[test]
    fn contradictory_fin_does_not_establish_a_final_length() {
        let data = observed(1, 100, b"abc");
        let fin = Segment {
            fin: true,
            ..observed(2, 102, b"")
        };
        let later_fin = Segment {
            fin: true,
            ..observed(3, 103, b"")
        };
        assert_eq!(
            assemble(100, &[data, fin], 20).unwrap().fin,
            Fin::Conflicting
        );
        assert_eq!(
            assemble(100, &[fin, later_fin], 20).unwrap().fin,
            Fin::Conflicting
        );
    }

    #[test]
    fn entirely_post_cap_payload_updates_only_the_observed_extent() {
        let segments = [observed(1, 100, b"ab"), observed(2, 200, b"xyz")];
        let result = assemble(100, &segments, 4).unwrap();
        assert_eq!(
            result.spans,
            [
                known(0, 1, b"ab"),
                Span {
                    start: 2,
                    end: 4,
                    kind: SpanKind::Missing,
                },
            ]
        );
        assert_eq!(result.observed_extent, 103);
        assert_eq!(result.fin, Fin::Unobserved);
        assert!(result.policy_limited);
    }

    #[test]
    fn rejects_invalid_lengths_repeated_ids_and_sequences_at_or_beyond_the_half_space() {
        let malformed = Segment {
            declared_payload_len: 1,
            ..observed(1, 100, b"ab")
        };
        assert_eq!(
            assemble(100, &[malformed], 20),
            Err(AssembleError::InvalidCapturedLength(1))
        );
        let copy = observed(2, 100, b"a");
        assert_eq!(
            assemble(100, &[copy, copy], 20),
            Err(AssembleError::DuplicateFrame(2))
        );
        for segment in [
            observed(3, 100 + HALF_SPACE, b"a"),
            observed(3, 100 + HALF_SPACE - 1, b"a"),
            observed(3, 99, b"a"),
            Segment {
                fin: true,
                ..observed(3, 100 + HALF_SPACE - 1, b"")
            },
        ] {
            assert_eq!(
                assemble(100, &[segment], 20),
                Err(AssembleError::SequenceRange(3))
            );
        }
    }

    #[test]
    fn rejects_work_segment_span_and_output_exhaustion() {
        let segment = observed(0, 100, b"a");
        assert_eq!(
            assemble(100, &[], MAX_SPAN_BYTES + 1),
            Err(AssembleError::SpanLimit)
        );
        assert_eq!(
            assemble(100, &vec![segment; MAX_SEGMENTS + 1], 20),
            Err(AssembleError::SegmentLimit)
        );

        let span = MAX_SPAN_BYTES as usize;
        let full = vec![b'a'; span];
        let copies: Vec<_> = (0..=MAX_WORK_BYTES / span)
            .map(|frame| observed(frame as u64, 100, &full))
            .collect();
        assert_eq!(
            assemble(100, &copies, MAX_SPAN_BYTES),
            Err(AssembleError::WorkLimit)
        );

        let size = MAX_OUTPUT_SPANS + 1;
        let first = vec![b'a'; size];
        let second: Vec<_> = (0..size)
            .map(|index| if index % 2 == 0 { b'a' } else { b'b' })
            .collect();
        assert_eq!(
            assemble(
                100,
                &[observed(1, 100, &first), observed(2, 100, &second)],
                MAX_SPAN_BYTES
            ),
            Err(AssembleError::OutputLimit)
        );
    }
}
