use super::CachedRegex;
use super::{Finding, LineContext, ScanState, Severity, add_line, nearby_lines};

pub(super) fn analyze_runtime_simulation(
    context: &LineContext<'_>,
    proc_declaration: bool,
    state: &ScanState,
    findings: &mut Vec<Finding>,
) {
    let in_update = !state.hot_proc_indents.is_empty() && state.draw_proc_indents.is_empty();
    let in_draw = !state.draw_proc_indents.is_empty();
    analyze_simulation_configuration(context, in_update, in_draw, findings);
    analyze_update_rendering(context, proc_declaration, in_update, findings);
    analyze_simulation_comparisons(context, in_update, in_draw, findings);
    analyze_simulation_determinism(context, in_update, findings);
    analyze_per_frame_formatting(context, proc_declaration, in_update, in_draw, findings);
    analyze_input_polling(context, proc_declaration, in_draw, findings);
    analyze_sound_playback(context, in_update, in_draw, findings);
    analyze_hot_loop_saves(context, in_update, in_draw, findings);
}

fn analyze_simulation_configuration(
    context: &LineContext<'_>,
    in_update: bool,
    in_draw: bool,
    findings: &mut Vec<Finding>,
) {
    if (in_update || in_draw)
        && SCREEN_DIMENSION.is_match(context.lower)
        && SCREEN_NUMBER.is_match(context.lower)
        && !CONFIG_WORD.is_match(context.lower)
    {
        add_line(
            findings,
            context,
            "nim-hardcoded-screen-size",
            "screen dimension appears hardcoded instead of using config",
            "low",
            Some(Severity::Info),
        );
    }
    if in_update && context.lower.contains("* dt") && PHYSICS_WORD.is_match(context.lower) {
        let nearby = nearby_lines(context.lines, context.index, 10, 10).to_ascii_lowercase();
        if !nearby.contains("fixed") {
            add_line(
                findings,
                context,
                "nim-physics-variable-timestep",
                "physics integration uses variable dt without fixed timestep",
                "low",
                Some(Severity::Info),
            );
        }
    }
}

fn analyze_update_rendering(
    context: &LineContext<'_>,
    proc_declaration: bool,
    in_update: bool,
    findings: &mut Vec<Finding>,
) {
    if in_update
        && !proc_declaration
        && DRAW_IN_UPDATE.is_match(context.lower)
        && !context.lower.contains("debug")
    {
        add_line(
            findings,
            context,
            "nim-draw-call-in-update",
            "draw/render call appears inside update proc",
            "medium",
            Some(Severity::Warn),
        );
    }
}

fn analyze_simulation_comparisons(
    context: &LineContext<'_>,
    in_update: bool,
    in_draw: bool,
    findings: &mut Vec<Finding>,
) {
    if in_update && context.line.contains(" == ") && PHYSICS_FLOAT.is_match(context.lower) {
        add_line(
            findings,
            context,
            "nim-float-equality-physics",
            "floating-point equality comparison in update/sim code",
            "low",
            Some(Severity::Info),
        );
    }
    if (in_update || in_draw)
        && DISTANCE_CALL.is_match(context.lower)
        && context.lower.contains(" == 0")
    {
        add_line(
            findings,
            context,
            "nim-missing-epsilon-distance",
            "distance compared exactly to zero",
            "low",
            Some(Severity::Info),
        );
    }
}

fn analyze_simulation_determinism(
    context: &LineContext<'_>,
    in_update: bool,
    findings: &mut Vec<Finding>,
) {
    if in_update
        && RAND_SIMULATION.is_match(context.lower)
        && !context.lower.contains("rng")
        && !context.lower.contains("seed")
    {
        add_line(
            findings,
            context,
            "nim-random-in-simulation",
            "unseeded random call in update/sim proc",
            "low",
            Some(Severity::Info),
        );
    }
    if in_update && WALL_CLOCK.is_match(context.lower) {
        add_line(
            findings,
            context,
            "nim-wall-clock-in-update",
            "wall-clock time used inside update/sim proc",
            "medium",
            Some(Severity::Warn),
        );
    }
}

fn analyze_per_frame_formatting(
    context: &LineContext<'_>,
    proc_declaration: bool,
    in_update: bool,
    in_draw: bool,
    findings: &mut Vec<Finding>,
) {
    if (in_update || in_draw)
        && !proc_declaration
        && (context.raw.contains("$\"")
            || context.raw.contains("$(")
            || context.lower.contains(".format(")
            || context.lower.contains("formatstring"))
    {
        add_line(
            findings,
            context,
            "nim-per-frame-string-format",
            "string formatting appears inside update/draw loop",
            "low",
            Some(Severity::Info),
        );
    }
}

fn analyze_input_polling(
    context: &LineContext<'_>,
    proc_declaration: bool,
    in_draw: bool,
    findings: &mut Vec<Finding>,
) {
    if in_draw && !proc_declaration && INPUT_CALL.is_match(context.lower) {
        add_line(
            findings,
            context,
            "nim-input-in-draw",
            "input polling appears inside draw/render proc",
            "medium",
            Some(Severity::Warn),
        );
    }
}

fn analyze_sound_playback(
    context: &LineContext<'_>,
    in_update: bool,
    in_draw: bool,
    findings: &mut Vec<Finding>,
) {
    if !(in_update || in_draw) || !SOUND_CALL.is_match(context.lower) {
        return;
    }
    let nearby = context.lines[context.index.saturating_sub(3)..=context.index]
        .join("\n")
        .to_ascii_lowercase();
    if !nearby.contains("pressed") {
        add_line(
            findings,
            context,
            "nim-sound-every-frame",
            "sound played in hot loop without an edge/trigger guard",
            "medium",
            Some(Severity::Warn),
        );
    }
}

fn analyze_hot_loop_saves(
    context: &LineContext<'_>,
    in_update: bool,
    in_draw: bool,
    findings: &mut Vec<Finding>,
) {
    if (in_update || in_draw) && SAVE_CALL.is_match(context.lower) {
        add_line(
            findings,
            context,
            "nim-save-in-update",
            "save/write appears inside update/draw loop",
            "medium",
            Some(Severity::Warn),
        );
    }
}

regexes! {
    SCREEN_DIMENSION = r"screenwidth|screenheight|windowwidth|windowheight";
    SCREEN_NUMBER = r"\b(?:320|360|480|540|640|720|768|1080|1280|1440|1920)\b";
    CONFIG_WORD = r"config|cfg";
    PHYSICS_WORD = r"velocity|accel|force|gravity|physics|integrate|simulate";
    DRAW_IN_UPDATE = r"drawtext\(|drawrect\(|drawcircle\(|drawline\(|drawtexture\(|render\(";
    PHYSICS_FLOAT = r"\d\.\d|\.x\b|\.y\b|pos\.|vel\.|speed|gravity|\.mass|\.force";
    DISTANCE_CALL = r"\b(?:dist|distance)\(";
    RAND_SIMULATION = r"\b(?:rand|random)\(";
    WALL_CLOCK = r"gettime\(|\bnow\(|epochtime\(|getmonotonic";
    INPUT_CALL = r"keydown\(|keyup\(|keypressed\(";
    SOUND_CALL = r"playsound\(|playmusic\(|playsfx\(";
    SAVE_CALL = r"writefile\(|savefile\(|\.save\(|savestate\(";
}
