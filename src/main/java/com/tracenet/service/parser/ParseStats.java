package com.tracenet.service.parser;

public record ParseStats(
        long nonBlankLines,
        long recordsParsed,
        long recordsFailed,
        long headerLinesSkipped
) {}
