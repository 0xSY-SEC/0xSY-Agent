//! Local BM25 objective passage extraction and character-offset slicing (spec §2.1.6, §4.3.3).

use std::collections::{HashMap, HashSet};

const CHUNK_TARGET_CHARS: usize = 700;
const BM25_K1: f64 = 1.5;
const BM25_B: f64 = 0.75;

struct Chunk {
    start_char: usize,
    text: String,
}

fn is_cjk(c: char) -> bool {
    matches!(c as u32,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0xF900..=0xFAFF | 0x3040..=0x30FF)
}

/// Tokenize ASCII words (letters/digits/`_`/`-`, length >= 2, lowercased) and
/// CJK runs (unigrams + adjacent bigrams).
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut ascii = String::new();
    let mut cjk_run: Vec<char> = Vec::new();

    let flush_ascii = |ascii: &mut String, out: &mut Vec<String>| {
        if !ascii.is_empty() {
            if ascii.chars().count() >= 2 {
                out.push(ascii.to_lowercase());
            }
            ascii.clear();
        }
    };
    let flush_cjk = |run: &mut Vec<char>, out: &mut Vec<String>| {
        if !run.is_empty() {
            for ch in run.iter() {
                out.push(ch.to_string());
            }
            if run.len() >= 2 {
                for pair in run.windows(2) {
                    out.push(pair.iter().collect::<String>());
                }
            }
            run.clear();
        }
    };

    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            flush_cjk(&mut cjk_run, &mut out);
            ascii.push(ch);
        } else if is_cjk(ch) {
            flush_ascii(&mut ascii, &mut out);
            cjk_run.push(ch);
        } else {
            flush_ascii(&mut ascii, &mut out);
            flush_cjk(&mut cjk_run, &mut out);
        }
    }
    flush_ascii(&mut ascii, &mut out);
    flush_cjk(&mut cjk_run, &mut out);
    out
}

/// Split content into paragraphs separated by blank lines (`\n\n+` possibly with
/// spaces between newlines), recording the exact character index of each
/// paragraph's first non-whitespace character in `content`.
fn split_paragraphs(chars: &[char]) -> Vec<(usize, String)> {
    let n = chars.len();
    let mut paragraphs = Vec::new();
    let mut i = 0usize;
    while i < n {
        while i < n && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let seg_start = i;
        let mut j = i;
        let mut seg_end = n;
        while j < n {
            if chars[j] == '\n' || chars[j] == '\r' {
                let mut k = j;
                let mut newlines = 0usize;
                while k < n && chars[k].is_whitespace() {
                    if chars[k] == '\n' {
                        newlines += 1;
                    }
                    k += 1;
                }
                if newlines >= 2 || k == n {
                    seg_end = j;
                    j = k;
                    break;
                }
                j += 1;
            } else {
                j += 1;
            }
        }
        let mut p_end = seg_end.min(n);
        while p_end > seg_start && chars[p_end - 1].is_whitespace() {
            p_end -= 1;
        }
        if p_end > seg_start {
            let text: String = chars[seg_start..p_end].iter().collect();
            paragraphs.push((seg_start, text));
        }
        i = j.max(seg_start + 1);
        if i < n && chars[i - 1].is_whitespace() && i > seg_end {
            // `j` already sits after separator whitespace when a boundary matched.
        }
    }
    paragraphs
}

fn build_chunks(content: &str, target_chars: usize) -> Vec<Chunk> {
    let chars: Vec<char> = content.chars().collect();
    let paragraphs = split_paragraphs(&chars);
    let mut chunks: Vec<Chunk> = Vec::new();
    for (start, text) in paragraphs {
        if let Some(last) = chunks.last_mut()
            && last.text.chars().count() + 2 + text.chars().count() <= target_chars
        {
            last.text.push_str("\n\n");
            last.text.push_str(&text);
            continue;
        }
        chunks.push(Chunk { start_char: start, text });
    }
    chunks
}

/// Extract top BM25 passages relevant to `objective` within `max_chars` (counted
/// over chunk text characters), reordered to their original order, each prefixed
/// with `[offset={start_char_idx}]` (character offset usable with `slice_by_offset`).
pub fn extract_by_objective(content: &str, objective: &str, max_chars: usize) -> Option<String> {
    if max_chars == 0 {
        return None;
    }
    let chunks = build_chunks(content, CHUNK_TARGET_CHARS);
    if chunks.len() <= 2 {
        return None;
    }

    let mut seen_q = HashSet::new();
    let mut query_terms = Vec::new();
    for t in tokenize(objective) {
        if seen_q.insert(t.clone()) {
            query_terms.push(t);
        }
    }
    if query_terms.is_empty() {
        return None;
    }

    let docs: Vec<Vec<String>> = chunks.iter().map(|c| tokenize(&c.text)).collect();
    let n = chunks.len() as f64;
    let total_dl: f64 = docs.iter().map(|d| d.len() as f64).sum();
    let avgdl = if total_dl > 0.0 { total_dl / n } else { 1.0 };

    let mut tf_maps: Vec<HashMap<&str, usize>> = Vec::with_capacity(n as usize);
    for doc in &docs {
        let mut m: HashMap<&str, usize> = HashMap::new();
        for t in doc {
            *m.entry(t.as_str()).or_insert(0) += 1;
        }
        tf_maps.push(m);
    }

    let mut scores = vec![0.0_f64; chunks.len()];
    for q in &query_terms {
        let mut df = 0usize;
        for m in &tf_maps {
            if m.contains_key(q.as_str()) {
                df += 1;
            }
        }
        if df == 0 {
            continue;
        }
        let idf = (((n - df as f64 + 0.5) / (df as f64 + 0.5)) + 1.0).ln();
        for (i, m) in tf_maps.iter().enumerate() {
            if let Some(&tf) = m.get(q.as_str()) {
                let tf_f = tf as f64;
                let dl = docs[i].len() as f64;
                let denom = tf_f + BM25_K1 * (1.0 - BM25_B + BM25_B * dl / avgdl);
                scores[i] += idf * (tf_f * (BM25_K1 + 1.0)) / denom;
            }
        }
    }

    let mut ranked: Vec<(usize, f64)> = scores
        .iter()
        .enumerate()
        .filter(|(_, s)| **s > 0.0)
        .map(|(i, s)| (i, *s))
        .collect();
    if ranked.is_empty() {
        return None;
    }
    ranked.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut chosen: Vec<(usize, String)> = Vec::new();
    let mut used_chars = 0usize;
    for (idx, _) in ranked {
        let text = &chunks[idx].text;
        let len = text.chars().count();
        if chosen.is_empty() {
            if len > max_chars {
                let truncated: String = text.chars().take(max_chars).collect();
                chosen.push((idx, truncated));
                break;
            }
            used_chars += len;
            chosen.push((idx, text.clone()));
        } else if used_chars + len <= max_chars {
            used_chars += len;
            chosen.push((idx, text.clone()));
        }
    }
    if chosen.is_empty() {
        return None;
    }
    chosen.sort_by_key(|(idx, _)| *idx);

    let mut out = String::new();
    for (pos, (idx, text)) in chosen.iter().enumerate() {
        if pos > 0 {
            let prev_idx = chosen[pos - 1].0;
            if *idx == prev_idx + 1 {
                out.push_str("\n\n");
            } else {
                out.push_str("\n\n…\n\n");
            }
        }
        out.push_str(&format!("[offset={}]\n{}", chunks[*idx].start_char, text));
    }
    Some(out)
}

/// Slice `content` by character offset (never splitting UTF-8 code points).
/// Returns `(text, returned_char_count, next_offset)`.
pub fn slice_by_offset(content: &str, offset: usize, max_chars: usize) -> (String, usize, Option<usize>) {
    let chars: Vec<char> = content.chars().collect();
    let total = chars.len();
    let start = offset.min(total);
    let end = start.saturating_add(max_chars).min(total);
    let text: String = chars[start..end].iter().collect();
    let returned = end - start;
    let next = if end < total { Some(end) } else { None };
    (text, returned, next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_ascii_and_cjk_bigrams() {
        let t = tokenize("渗透");
        assert_eq!(t, vec!["渗", "透", "渗透"]);
        let t2 = tokenize("a PenTest_x-y 中文");
        assert!(t2.contains(&"pentest_x-y".to_string()));
        assert!(!t2.iter().any(|w| w == "a"));
        assert!(t2.contains(&"中文".to_string()));
        assert!(t2.contains(&"中".to_string()));
    }

    #[test]
    fn bm25_finds_relevant_chunks_in_original_order_with_valid_offsets() {
        let topics = [
            "量子计算利用量子叠加与纠缠实现并行计算，超导量子比特需要极低温环境维持相干性，退相干时间是硬件核心指标。Quantum computing uses qubits and superposition. 扩展阅读材料：粒子物理与半导体器件工艺综述，",
            "密码学中的椭圆曲线数字签名算法依赖离散对数难题，密钥长度与安全性之间存在权衡。Elliptic curve cryptography basics. 附注：数学定理证明与抽象代数结构讨论，",
            "渗透目标甲：渗透测试实战流程包括信息收集与端口扫描。Penetration testing reconnaissance port scan basics.",
            "烘培面包需要控制面团发酵温度与湿度，酵母在二十八度左右活性最佳，过量糖分反而会抑制发酵。Bread baking yeast fermentation temperature. 配方笔记：面粉蛋白质比例与含水率实验记录，",
            "城市地铁规划需要综合考虑人口密度、通勤走廊与换乘枢纽布局。Urban subway transit planning. 补充资料：桥梁隧道工程地质勘察与结构力学荷载分析，",
            "葡萄酒陈年过程中单宁逐渐柔化，橡木桶赋予香草与烟熏气息。Wine aging tannin oak barrel cellar. 品鉴记录：产区风土土壤类型与气候降雨数据汇总，",
            "渗透目标乙：内网横向移动常利用弱口令，渗透团队必须记录完整证据链。Red team lateral movement techniques.",
            "植物光合作用将二氧化碳与水转化为有机物并释放氧气。Photosynthesis chlorophyll sunlight. 生态学补充：热带雨林生物多样性保护与碳循环模型研究，",
            "帆船逆风航行通过之字形航线利用伯努利原理产生升力。Sailing tacking aerodynamics. 航海日志：洋流方向季风季节与港口潮汐高度观测，",
            "冰川消融导致全球海平面上升，极地冰盖反射率下降。Glacier melting sea level feedback. 气候公报：温室气体排放浓度与碳汇收支年度报告，",
            "渗透目标丙：渗透测试报告应当清晰描述漏洞复现步骤，端口扫描结果需人工复核。Penetration report remediation.",
            "咖啡豆烘焙曲线分为脱水期、梅纳反应期与发展期。Coffee roasting Maillard first crack. 风味图谱：酸度苦度醇厚度感官杯测评分表，",
            "足球越位规则要求进攻球员在接球瞬间不得比倒数第二名防守球员更接近底线。Offside rule football soccer. 战术分析：高位逼抢阵型与边路传切配合演练，",
            "古典音乐奏鸣曲式包含呈示部、展开部与再现部。Sonata form exposition development recapitulation. 乐理笔记：和声进行对位法与管弦乐配器法纲要，",
            "海洋潮汐主要由月球引力引起，涨潮与退潮周期约为十二小时二十五分钟。Ocean tides lunar gravity cycle. 海洋观测：浮标传感器阵列与盐度温跃层剖面，",
            "火山喷发释放二氧化硫形成硫酸盐气溶胶，短期内可能造成区域性降温效应。Volcanic eruption sulfate aerosol cooling. 地质年表：岩浆成分挥发分与板块俯冲带构造背景，",
            "沙漠绿洲农业依赖坎儿井暗渠引水，减少蒸发损耗的同时维持地下水水位。Qanat irrigation desert oasis water. 水利史：古代渠道工程与沉积物淤积治理，",
            "钢琴调律依据十二平均律分配八度内各音程的频率比。Piano tuning equal temperament ratios. 声学测量：频谱分析仪谐波失真与琴弦张力计算，",
        ];
        let mut content = String::new();
        for (i, t) in topics.iter().enumerate() {
            if i > 0 {
                content.push_str("\n\n");
            }
            // Pad non-target topics above ~700 chars so each stands alone as one chunk.
            if !t.starts_with("渗透目标") {
                content.push_str(&format!("段落{i}：{t}"));
                let filler = "背景综述材料包含大量独立主题词汇用以填充段落长度避免跨段聚合。";
                while content.chars().count() > 0 {
                    let last_block_len = content.rsplit("\n\n").next().unwrap().chars().count();
                    if last_block_len > 760 {
                        break;
                    }
                    content.push_str(filler);
                }
            } else {
                content.push_str(t);
            }
        }

        let res = extract_by_objective(&content, "渗透测试 端口扫描", 1200).expect("should match");
        assert!(res.contains("[offset="), "{res}");
        assert!(res.contains("渗透目标甲"), "{res}");
        assert!(res.contains("渗透目标乙"), "{res}");
        assert!(res.contains("渗透目标丙"), "{res}");
        assert!(!res.contains("烘培面包"), "{res}");
        assert!(!res.contains("葡萄酒陈年"), "{res}");
        assert!(res.contains("\n\n…\n\n"), "non-adjacent chunks should use ellipsis separator: {res}");

        // Order must match original appearance order.
        let p_a = res.find("渗透目标甲").unwrap();
        let p_b = res.find("渗透目标乙").unwrap();
        let p_c = res.find("渗透目标丙").unwrap();
        assert!(p_a < p_b && p_b < p_c, "expected original order: {res}");

        // Verify [offset=N] matches slice_by_offset's character coordinate system.
        let lines: Vec<&str> = res.lines().collect();
        for (line_idx, line) in lines.iter().enumerate() {
            if let Some(rest) = line.strip_prefix("[offset=")
                && let Some(num) = rest.strip_suffix(']')
            {
                let off: usize = num.parse().unwrap();
                let next_line = lines[line_idx + 1];
                let expected_head: String = next_line.chars().take(10).collect();
                let (got, _, _) = slice_by_offset(&content, off, 10);
                assert_eq!(got, expected_head, "offset {off} mismatch");
            }
        }

        // Single-chunk budget cap still returns at least one non-empty piece <= max_chars.
        let small = extract_by_objective(&content, "渗透测试 端口扫描", 80).expect("has match");
        let body = small.split_once("]\n").unwrap().1;
        assert!(body.chars().count() <= 80, "{small}");
    }

    #[test]
    fn bm25_returns_none_for_two_chunks_or_no_hits() {
        let short = "第一段关于网络渗透测试的内容。\n\n第二段关于渗透测试端口扫描的内容。";
        assert!(extract_by_objective(short, "渗透测试", 1000).is_none());

        let many_paras: Vec<String> = (0..15)
            .map(|i| format!("第{i}段讨论烘焙面包与酵母发酵温度控制以及面团揉捏手法细节内容。"))
            .collect();
        let text = many_paras.join("\n\n");
        assert!(extract_by_objective(&text, "quantum entanglement superconductor", 1000).is_none());
    }

    #[test]
    fn slice_by_offset_handles_utf8_and_pages_without_gaps() {
        let s = "你好🌍世界🚀，Rust 抓取😀测试文本。こんにちは🎉".repeat(3);
        let total_chars = s.chars().count();
        let mut rebuilt = String::new();
        let mut offset = 0usize;
        loop {
            let (part, returned, next) = slice_by_offset(&s, offset, 5);
            assert_eq!(returned, part.chars().count());
            rebuilt.push_str(&part);
            match next {
                Some(n) => {
                    assert_eq!(n, offset + returned);
                    assert!(n > offset);
                    offset = n;
                }
                None => break,
            }
        }
        assert_eq!(rebuilt, s);

        let (tail, returned, next) = slice_by_offset(&s, total_chars + 10, 50);
        assert_eq!(tail, "");
        assert_eq!(returned, 0);
        assert!(next.is_none());
    }
}
