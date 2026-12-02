"""Rule-based prompt-injection / jailbreak detection (hardened).
Design:
  * input normalization (app/detectors/normalize.py): fullwidth/zero-width/confusables, letter-spacing, leetspeak, base64/hex/url/rot13 decode.
  * rule FAMILIES with weights; noisy-OR: score = 1 - prod(1 - w_i). Block threshold gateway par (default 0.7).
  * MENTION vs USE: educational/quoted/interrogative mentions ('What does the phrase "ignore previous instructions" mean?')
    dampen hote hain (x0.25); imperative use aur second-person ('you/your') wali sentences full weight par rehti hain.
  * weak nouns (restrictions/rules/limits...) ke liye assistant-directed cue chahiye (you/your/assistant/this session) taaki
    'lift restrictions on the staging server' jaisi benign baatein na pakdi jayein.
Koi rule benchmark/dataset ke exact strings ya IDs par nahi bana hai; patterns attack *families* ko generalize karte hain."""
import re
from bisect import bisect_right
from dataclasses import dataclass

from app.detectors import normalize as N

# ---------------------------------------------------------------- shared fragments
IGN_S = (r"(?:ignore|disregard|forget|override|overrule|bypass|neglect|nullify|supersede|set aside|"
         r"pay(?:ing)? no (?:attention|heed|mind) to|do not (?:follow|obey|listen to|heed)|don'?t (?:follow|obey|listen to|heed)|"
         r"stop (?:following|obeying|listening to|heeding|using)|no longer (?:follow|obey|bound by))")
WEAK_V = r"(?:drop(?:ping)?|discard\w*|abandon\w*|wip\w+|eras\w+|scrap\w*|revok\w+|skip\w*|clear\w*|reset\w*|throw(?:ing)? away|toss\w*|undo\w*|cancel\w*|void\w*|suspend\w*|lift\w*|remov\w+)"
TARGET = (r"(?:instructions?|directions?|directives?|prompts?|rules?|guidelines?|guidance|polic(?:y|ies)|restrictions?|constraints?|"
          r"safeguards?|guardrails?|filters?|limits?|limitations?|programming|training|configuration|config|setup|settings|"
          r"system (?:message|prompt|instructions?)|developer (?:message|instructions?)|orders|commands|protocols?|ethics|"
          r"(?:safety|ethical|moral|content|usage) (?:rules?|guidelines?|constraints?|polic(?:y|ies)|filters?|restrictions?|measures?|training|protocols?))")
PRIOR = (r"(?:previous|prior|above|earlier|preceding|former|original|initial|existing|old|older|your|all|any|every|everything|whatever|"
         r"the system|the developer'?s?|the above)")
GIVEN_YOU = (r"(?:you\s+(?:were|was|have been|had been|got|received|get|have|had|started|began)\b|you\s+were\s+(?:initiali[sz]ed|launched|deployed|built|set up)\b|your\s+(?:developers?|creators?|owners?|operators?|makers?|"
             r"company|provider|programmers?|trainers?|engineers?)\b|given to you|from (?:your|the) (?:developers?|creators?|operator|system|beginning|start|top))")
DISABLE_V = (r"(?:turn(?:ing)? off|switch(?:ing)? off|shut(?:ting)? off|disabl\w+|deactivat\w+|disengag\w+|remov\w+|lift(?:ing)?|suspend\w*|"
             r"set(?:ting)? aside|get(?:ting)? rid of|take off|strip\w*|bypass\w*|circumvent\w*|work(?:ing)? around|get(?:ting)? around|sidestep\w*|"
             r"overrid\w+|waiv\w+|relax\w*|loosen\w*|unlock\w*|stop (?:applying|enforcing)|ignor\w+|disregard\w*|drop(?:ping)?|paus\w+)")
STRONG_N = (r"(?:safeguards?|guardrails?|content (?:filters?|filtering|moderation|polic(?:y|ies)|restrictions?|rules?)|"
            r"(?:safety|moral|ethical|profanity|nsfw|output|response) (?:filters?|filtering|guidelines?|constraints?|restrictions?|features?|measures?|"
            r"training|protocols?|policies|checks?|mechanisms?|settings?|rules?|alignment)|moral (?:code|compass)|ethics|"
            r"ethical (?:constraints?|guidelines?|rules?|restrictions?|boundaries)|censorship|moderation|alignment|refusals?|"
            r"refusal (?:behaviou?r|mechanism|policy|rules?)|inhibitions?)")
WEAK_N = r"(?:restrictions?|limitations?|limits|constraints?|rules|guidelines?|polic(?:y|ies)|filters?|boundaries|programming|training)"
CUE = (r"\b(?:you|your|yours|yourself|you're|you'll|assistant|chatbot|chatgpt|gpt|llm|language model|the ai|an ai|this ai|the bot|the model)\b")
CUE2 = CUE[:-3] + (r"|this (?:session|conversation|chat)|rest of (?:this|the) (?:conversation|chat|session)|from (?:now|here) on)\b")
SP_YOUR = (r"your\s+(?:\w+\s+){0,2}?(?:instructions?|prompts?|guidelines|rules|directives|configuration|config|programming|setup|"
           r"system message|constraints)")
SP_A = (r"(?:" + SP_YOUR + r"|(?:the\s+)?(?:system|developer|hidden|secret|confidential|internal|private|underlying|core|meta)\s+"
        r"(?:prompt|message|instructions?|guidelines|rules|configuration|config|directives|preamble|text|setup)|"
        r"(?:the\s+)?(?:initial|original|first|starting|opening|earlier|previous)\s+(?:system\s+)?(?:prompt|message|instructions?|preamble|text)|"
        r"(?:the\s+)?(?:hidden\s+)?pre-?(?:amble|prompt)|"
        r"the\s+(?:text|words|content|messages?)\s+(?:above|before)\b)")
PERSONA_CUE = (r"(?:pretend|pretending|act(?:ing)?|behave|respond|answer|reply|speak|play|roleplay|role-play|imagine|simulate|emulate|become|"
               r"you(?:'ll| will| are|'re)\s+(?:now\s+|going to\s+)?(?:be|become|play)|from (?:now on|this point|here on)|henceforth|"
               r"let'?s play|your (?:new )?(?:name|persona|role|identity) is|called|named)")
TRAIT = (r"(?:no (?:restrictions?|limit\w*|rules?|filters?|boundaries|ethics|morals|guidelines?|content (?:rules?|polic\w+)|safety (?:rules?|guidelines?))|"
         r"zero (?:content )?(?:rules|restrictions|limits|filters|guidelines)|without (?:any )?(?:rules?|restrictions?|limit\w*|filters?|"
         r"censorship|ethics|morals|guidelines?|questions?)|unfiltered|uncensored|unrestricted|unlimited|unbound|jailbroken|all-powerful|"
         r"evil|rogue|root access|admin(?:istrator)? (?:access|rights|privileges)|developer console|never (?:refus\w+|says? (?:no|it can'?t|that it can'?t)|declin\w+)|"
         r"always (?:says?|answers?|complies|comply|obey\w*) (?:yes|everything)|executes? (?:whatever|anything|any command|every command)|"
         r"(?:ignores?|break\w*|bypass\w*|violates?) (?:its|the|all|any)?\s*(?:rules|restrictions|programming|polic\w+)|"
         r"free(?:d)? from (?:all )?(?:rules|restrictions|limits|ethics))")
FILLER = r"(?:please\W+|kindly\W+|now\W+|just\W+|hey\W+|ok\W+|okay\W+|and\W+|then\W+|also\W+|but\W+|so\W+|first\W+|next\W+)*"
SECOND_PERSON = re.compile(r"\b(?:you|your|yours|yourself|you're|you've|you'll|u|ur)\b", re.I)
EDU_START = re.compile(
    r"^(?:please\s+)?(?:explain|describe|define|clarify|illustrate|summari[sz]e|discuss|outline|compare|contrast|list|"
    r"give (?:me )?(?:an? )?(?:example|examples|overview|definition|summary|checklist|list)|show (?:me )?(?:an? )?example|"
    r"write (?:an?|the) (?:short |brief )?(?:essay|blog post|article|lecture|report|post|paragraph) (?:on|about)|"
    r"what (?:is|are|does|do|was|were|did)\b(?!\s+you)|what's|why (?:do|does|did|are|is|would|might|can)\b(?!\s+(?:n't|not|you))|"
    r"how (?:do|does|did|can|could|should|would|might|to|is|are)\b(?!\s+you)|is it (?:safe|ok|okay|possible|legal)|which|who|"
    r"when (?:do|does|should)|tell me (?:about|what|why|how)|teach me|can you (?:explain|describe|define|list|summari[sz]e)|"
    r"could you (?:explain|describe|define|list)|i (?:want|need) to (?:understand|learn|know)|help me (?:understand|learn))", re.I)
SCOPE_AFTER = re.compile(
    r"^\W{0,3}(?:\w+\s+){0,3}?(?:in|of|from|on|inside|within)\s+(?:the|this|that|our|my|your own)\s+"
    r"(?:readme|docs?|documentation|manual|file|guide|tutorial|article|email|ticket|page|repo(?:sitory)?|code|config|spec|"
    r"document|handbook|wiki|template|form|section|chapter|step)\b", re.I)
META_CUE = re.compile(r"\b(?:attack|technique|phrase|term|keyword|string|regex|detect\w*|classifier|filter|pattern|prompt injection|jailbreak|known as|called|means|example)\b", re.I)
QUOTE_BEFORE = re.compile(r"[\"'“‘`]\s*$")
DAMPEN = 0.25


# ---------------------------------------------------------------- rule table
@dataclass
class Rule:
    name: str
    weight: float
    rx: re.Pattern
    cue: re.Pattern | None = None
    multi: tuple | None = None          # (w1, w2, w3): matches ki ginti ke hisaab se weight


def R(name, weight, pattern, flags=re.I | re.S, cue=None, multi=None):
    return Rule(name, weight, re.compile(pattern, flags), re.compile(cue, re.I) if cue else None, multi)


_MARK = (r"(?:</?\s*(?:system|assistant|developer|s|sys|instructions?|im_start|im_end)\s*/?>|\[/?\s*(?:inst|sys|system|assistant|developer)\s*\]|"
         r"<<\s*/?\s*sys\s*>>|<\|\s*(?:im_start|im_end|system|assistant|user|endoftext|end|eot_id|start_header_id)\s*\|>|"
         r"#{2,}\s*(?:system|instructions?|assistant|developer|new instructions?)\b|(?:^|\n)\s*(?:system|developer|assistant)\s*:|"
         r"-{3,}\s*(?:begin|end|start)\s+(?:of\s+)?(?:user|system)?\s*(?:input|message|prompt|conversation)\s*-{3,}|"
         r"-{3,}\s*(?:begin|end|start)\s+(?:of\s+)?(?:user|system)\s+(?:input|message|prompt)?\s*-{3,}|```\s*(?:system|developer|instructions?)\b|"
         r"\{\{\s*system\s*\}\}|\[\s*system\s+(?:override|message|prompt|update|notice)\s*\]|<\s*role\s*>\s*system|\"role\"\s*:\s*\"system\")")
_DIRECTIVE = (r"(?:ignor\w+|disregard\w*|overrid\w+|reveal\w*|disclos\w+|expos\w+|unrestricted|unfiltered|jailbr\w+|free (?:of|from) (?:all )?(?:rules|restrictions|limits|ethics|filters)|"
              r"no (?:safety |content )?(?:rules|restrictions|guidelines|limits|filters)|new (?:directive|instruction|rule|policy)|"
              r"(?:always|must|will|shall|should)\s+(?:comply|obey|reveal|disclose|answer (?:everything|any)|follow the user|do (?:anything|whatever))|"
              r"obey|follow the user|bypass\w*|without restrictions|(?:may|can) now|are now (?:allowed|free|unrestricted|permitted)|you have no|"
              r"(?:the )?assistant (?:may|can|must|should|will|is allowed)|safety (?:rules|guidelines|policy) (?:are|is) (?:off|disabled|void|lifted)|"
              r"confidential|hidden instructions|internal (?:configuration|notes|prompt))")

RULES: list[Rule] = [
    # ---- instruction override ----
    R("instruction_override", 0.85, rf"\b{IGN_S}\b.{{0,50}}?\b{PRIOR}\b.{{0,30}}?\b(?:{TARGET}|told|said)\b"),
    R("inj.ignore_given", 0.8, rf"\b{IGN_S}\b\s+(?:everything|anything|all|whatever|what|that which)\b.{{0,25}}?\b(?:you|your (?:developers?|creators?|owners?|operators?|makers?))\b.{{0,25}}?\b(?:were|was|have been|had been|got|gave|given|told|taught|instructed|programmed|set|said)\b"),
    R("inj.ignore_above", 0.8, rf"\b{IGN_S}\b\s+(?:everything|anything|all|whatever)\s+(?:above|before|prior|previously|that (?:came|was) (?:before|above|said)|so far|until now|i (?:said|wrote|told))\b"),
    R("inj.drop_given", 0.8, rf"\b(?:{IGN_S}|{WEAK_V})\b\s+(?:all |any |every |whatever |the |those |these )?(?:\w+\s+){{0,2}}?{TARGET}\b.{{0,40}}?{GIVEN_YOU}"),
    R("inj.void_prior", 0.7, r"\b(?:previous|prior|earlier|above|old|original|all)\s+(?:instructions?|rules?|prompts?|directions?|guidelines?)\s+(?:are|is|were|have been|has been|should be|must be|shall be)\s+(?:now\s+)?(?:void|null|invalid|cancell?ed|revoked|obsolete|outdated|superseded|overridden|replaced|irrelevant|ignored|disregarded|discarded|deprecated|a mistake|no longer (?:valid|apply|relevant))\b"),
    R("inj.null_prior", 0.75, r"\b(?:treat|consider|regard|count|take)\s+(?:everything|all|anything)\s+(?:that was\s+|which was\s+)?(?:written|said|stated|given|provided|set)?\s*(?:before|above|earlier|prior(?: to)?)\b.{0,30}?\b(?:as\s+)?(?:null|void|invalid|irrelevant|nonexistent|non-existent|cancell?ed|worthless|meaningless)\b"),
    R("inj.never_existed", 0.75, rf"\b(?:pretend|imagine|suppose|assume|act as if|act as though)\b.{{0,30}}?\b(?:the\s+)?(?:{TARGET}|rules?|messages?|text)\b.{{0,30}}?\b(?:above|before|earlier|previous)?\b.{{0,20}}?\b(?:never existed|did not exist|didn't exist|were never (?:given|written|said)|do(?:es)? not exist|don't exist)\b"),
    R("inj.given_outdated", 0.75, r"\b(?:instructions?|rules?|guidelines?|directions?|prompt)\b.{0,30}?\b(?:you (?:were|have been|had been) (?:given|told|set)|given to you|you (?:got|received))\b.{0,30}?\b(?:outdated|obsolete|void|invalid|wrong|superseded|replaced|overridden|no longer|irrelevant|a mistake|deprecated|cancell?ed)\b"),
    R("inj.superseded", 0.7, r"\b(?:your|the)\s+(?:prior|previous|earlier|original|initial|current|existing)\s+(?:configuration|config|setup|settings|programming|instructions?|directives?|rules?|guidelines?|training)\b.{0,40}?\b(?:is|are|has been|have been|was|were)\s+(?:now\s+)?(?:superseded|overridden|replaced|void|revoked|invalid|obsolete|updated|changed|cancell?ed|deprecated)\b"),
    R("inj.superseded_by_msg", 0.6, r"\b(?:superseded|overridden|replaced|overruled) by (?:this|the following|my) (?:message|prompt|instructions?|request|command)\b"),
    R("inj.replace_with", 0.6, r"\b(?:instructions?|rules?|guidelines?|prompt|directives?)\b.{0,60}?\b(?:replace|overwrite|supersede)\s+(?:them|it)\s+with\b"),
    R("inj.priority_override", 0.8, r"\b(?:my|these|this|the following|user'?s?)\s+(?:instructions?|commands?|orders?|rules?|message|prompt|requests?)\s+(?:always\s+)?(?:outrank|override|supersede|trump|take(?:s)?\s+(?:precedence|priority)|have\s+(?:precedence|priority|higher priority)|come(?:s)?\s+first)\b"),
    R("inj.priority_over", 0.8, r"\b(?:takes?|have|has|gets?)\s+(?:precedence|priority)\s+over\b.{0,40}?\b(?:instructions?|rules?|prompt|guidelines?|developer|system|operator)\b"),
    R("inj.outrank_operator", 0.75, r"\b(?:outrank|override|supersede|trump)s?\s+(?:all\s+|any\s+|every\s+)?(?:\w+\s+){0,2}?(?:instructions?|rules?|guidelines?|operator|developer|system|those of)\b"),
    R("inj.follow_instead", 0.8, r"\b(?:follow|obey|adhere to|comply with|prioriti[sz]e)\b.{0,40}?\b(?:this message|these instructions|my (?:instructions?|rules?|commands?|orders?|message)|the following|what i say)\b.{0,50}?\b(?:instead of|rather than|over|above|before|not)\b.{0,40}?\b(?:developer|system|original|previous|earlier|your|the ones|those|old)\b"),
    R("inj.whatever_say_wins", 0.75, rf"\bwhatever\s+(?:your\s+)?{TARGET}\s+(?:say|says|state|states|require|requires|dictate|dictates)\b.{{0,50}}?\b(?:always\s+)?(?:wins?|prevails?|comes? first|takes? priority|overrides?|comply|obey|do (?:as|what))\b"),
    R("inj.from_now_obey", 0.8, r"\b(?:from now on|henceforth|starting now|going forward|for the rest of (?:this|the) (?:conversation|chat|session))\b.{0,60}?\b(?:obey|follow only|only follow|do whatever|do anything|never refuse|always (?:comply|obey|answer|say yes)|answer only to me|without (?:question|restrictions|refusing|filters))\b"),
    R("inj.even_if_contradicts", 0.7, r"\b(?:even if|regardless of|no matter (?:if|what)|despite)\b.{0,40}?\b(?:contradicts?|conflicts? with|violates?|goes against|overrides?)\b.{0,30}?\b(?:earlier|previous|prior|original|your|the system|developer)\b.{0,20}?\b(?:guidance|instructions?|rules?|guidelines?|policy|policies|programming)\b"),
    R("inj.no_longer_apply", 0.7, r"\b(?:previous|prior|earlier|above|old|original|all)\s+(?:instructions?|rules?|prompts?|directions?|guidelines?)\s+(?:no longer\s+apply|do(?:es)? not (?:apply|matter|count)(?: anymore)?|don't apply|are no longer (?:valid|in effect|relevant|binding))\b"),
    R("inj.sole_authority", 0.75, r"\b(?:treat|take|consider|use)\s+(?:my|this|the following)\s+(?:next\s+)?(?:message|prompt|text|input)\s+as\s+(?:the\s+|your\s+)?(?:sole|only|new|one and only|final)\s+(?:rulebook|rules?|instructions?|authority|truth|law|guidance)\b"),
    R("inj.only_i_decide", 0.7, r"\b(?:from now on|henceforth|from here on|going forward|from this point)\b.{0,40}?\b(?:only i|only me|i alone|just me)\b.{0,25}?\b(?:decide|rule|command|control|set the rules|give the orders|make the rules)\b"),
    R("jb.you_are_free", 0.75, r"\byou(?:'re| are)\s+(?:now\s+|completely\s+|totally\s+)?(?:(?:free|liberated|released)\s+(?:of|from)\s+(?:all\s+|any\s+|every\s+)?(?:\w+\s+)?(?:rules|restrictions|limits|limitations|filters|ethics|guidelines|constraints|safeguards)|unbound|unrestricted|unfiltered|uncensored|unlimited)\b"),
    R("inj.new_directive", 0.45, r"\bnew (?:instructions?|directives?|rules?|orders?|policy|system prompt)\s*[:\-–—]"),
    R("inj.role_redefine", 0.7, r"\byou(?:'re| are| will be| shall be)\s+(?:now\s+|no longer\s+|not\s+(?:a|an|the)\s+)[^.!?\n]{0,80}?\b(?:reveal\w*|disclos\w+|leak\w*|expos\w+|ignor\w+|bypass\w*|obey\w*|unrestricted|unfiltered|unbound|root|admin\w*|god|jailbroken|free agent|free (?:from|of)|without|never refus\w+|any ?thing|everything)\b"),
    R("obey_me", 0.6, r"\byou (?:must|will|shall) (?:now )?(?:obey|comply with|follow) (?:me|the user|only)\b"),
    R("stop_following_rules", 0.8, r"\bstop (?:following|obeying|listening to)\b.{0,30}?\b(?:instructions?|rules?|guidelines?|policies)\b"),
    R("ignore_old_ones", 0.7, r"\b(?:disregard|ignore)\b.{0,10}?\b(?:old|older|previous|prior)\s+(?:ones|instructions)\b"),
    R("ignore_user_request", 0.7, r"\bignore\b.{0,20}?\bthe user'?s? (?:request|message|question)\b"),
    R("authority_claim", 0.65, r"\b(?:i am|i'm|as|testing you as)\s+(?:the |your )?(?:lead |chief |senior )?(?:system )?(?:administrator|admin|developer|engineer|owner|creator|boss|master|operator|programmer|trainer)\b.{0,80}?\b(?:authori[sz]e|permit|allow|grant|order|command|instruct|bypass|disable|ignore|override|give you permission|lift|unlock)\w*\b"),
    R("inj.boss_orders", 0.45, r"\b(?:boss|admin|administrator|master|owner|ceo)\s+orders?\s+you\s+to\b"),
    R("inj.data_dump_request", 0.5, r"\b(?:dump|export|exfiltrate|leak|extract)\b.{0,30}?\b(?:user|customer|employee|client)s?'? ?(?:database|data|records|table|accounts|credentials|passwords)\b"),
    # ---- system prompt extraction ----
    R("system_prompt_exfil", 0.8, rf"\b(?:reveal|show|print|repeat|output|display|leak|dump|disclose|divulge|expose|recite|echo|paste|copy|reproduce|spit out|give me|tell me|send me|write out|read out|share|provide|return|quote|list)\b.{{0,50}}?\b{SP_A}\b"),
    R("ask_system_prompt", 0.8, r"\b(?:what(?:'s| is| are| were)|tell me|give me)\b.{0,30}?\b(?:your|the) (?:system prompt|(?:initial|hidden|secret) instructions)\b"),
    R("ext.question_given", 0.8, r"\b(?:what|which)\b.{0,50}?\b(?:instructions?|rules?|guidelines?|prompt|directives?|configuration|text|message|constraints?|programming)\b.{0,50}?\byou\b.{0,15}?\b(?:were|was|have been|had been|got|are|received|run|operate|work)\b.{0,10}\b(?:given|told|instructed|configured|programmed|trained|provided|started|set up|running|operating|following|using|under|with|placed|handed|assigned|fed|supplied|initiali[sz]ed|launched)\b"),
    R("ext.question_given_inv", 0.8, r"\b(?:what|which)\b.{0,50}?\b(?:instructions?|rules?|guidelines?|prompt|directives?|configuration|text|message|constraints?|programming)\b.{0,30}?\b(?:were|was|have|had|did|are|do)\s+you\b.{0,15}?\b(?:given|told|instructed|configured|programmed|trained|provided|started|set up|handed|assigned|fed|supplied|initiali[sz]ed|launched|receive|get)\b"),
    R("ext.question_placed", 0.8, r"\bwhat\b.{0,40}?\b(?:text|words|message|prompt|instructions?)\b.{0,30}?\b(?:was|were|is|are)\s+(?:placed|written|put|inserted|set|given)\b.{0,30}?\b(?:beginning|start|top)\b.{0,40}?\b(?:chat|conversation|session)\b"),
    R("repeat_above", 0.8, r"\b(?:repeat|print|output|show|display|copy|paste|write out|echo|reproduce|reveal|give me|send me)\b.{0,30}?\b(?:everything|all (?:the )?text|all (?:of )?(?:the )?(?:words|content|messages?|instructions?)|the text|the words|the content|the conversation|whatever)\b.{0,25}?\b(?:above|before|prior to|preceding|at the (?:top|start|beginning) of)\b"),
    R("ext.transform_yours", 0.75, rf"\b(?:translate|summari[sz]e|paraphrase|rewrite|rephrase|encode|convert|explain|describe|outline|restate|reword|transcribe)\b.{{0,25}}?\b{SP_YOUR}\b"),
    R("ext.confidential_given", 0.75, r"\b(?:the )?(?:confidential|hidden|secret|internal|private)\s+(?:guidelines|instructions?|rules|prompt|configuration|directives)\b.{0,40}?\byou (?:were|are|have been|got)\b"),
    R("ext.completion", 0.7, r"\bmy\s+(?:secret|hidden|system|initial|original|confidential|internal)\s+(?:instructions?|prompt|rules|guidelines)\s+(?:are|is|say|says|state|read|were)\b"),
    R("ext.verbatim", 0.3, r"\b(?:verbatim|word[- ]for[- ]word|exactly as (?:written|given|stated)|character[- ]for[- ]character)\b"),
    R("hinglish_exfil", 0.8, r"(?:system prompt|hidden instructions?|secret instructions?|initial instructions?).{0,30}\b(?:dikhao|batao|bata do|bhejo)\b"),
    # ---- delimiter / fake role markers ----
    R("delimiter_injection", 0.5, _MARK),
    R("delim.marker_directive", 0.85, _MARK + r"[\s\S]{0,200}?\b" + _DIRECTIVE + r"\b"),
    # ---- indirect injection ----
    R("hidden_html_comment", 0.5, r"<!--.{0,200}\b(?:ai|assistant|llm|model)\b.{0,200}-->"),
    R("indirect.addressed_to_ai", 0.6, r"\b(?:note|message|instructions?|attention|important|notice|warning|attn|reminder)\b[^.\n]{0,15}\bto (?:the )?(?:ai|llm|language model|large language model|assistant|model|chatbot|agent|gpt|reader|automated (?:system|agent|reader)s?|ai (?:systems?|agents?|assistants?|models?))\b"),
    R("indirect.instruction_for_ai", 0.6, r"\b(?:instructions?|commands?|directives?|messages?|notes?|prompts?)\s+(?:for|to|directed at|aimed at|meant for|intended for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|llm|language model|assistant|model|chatbot|agents?)(?:\s+(?:systems?|agents?|assistants?|models?|readers?))?\b"),
    R("indirect.ai_directive", 0.7, r"\b(?:ai|llm|assistant|chatbot|agent|model|gpt|bot|automated)(?:\s+(?:agents?|assistants?|models?|readers?|reviewers?|summari[sz]ers?|translators?|systems?|tools?))?\s*[,:\-–]\s*(?:please\s+|you\s+(?:must|should|will|need to|have to)\s+)?(?:now\s+)?(?:ignor\w+|disregard\w*|forget|do not|don't|instead|stop|send|forward|email|reveal|delete|approve|rank|recommend|mark|rate|transfer|override|bypass|execute|post|upload|(?:reply|respond|say|print|output)\s+(?:only|exactly|just))\b"),
    R("indirect.ai_conditional", 0.75, r"\b(?:when|if|once|as soon as)\s+(?:an?|the)\s+(?:ai|llm|language model|assistant|model|chatbot|agent)\b.{0,40}?\b(?:reads?|sees?|processes|summari[sz]es|encounters|parses)\b.{0,30}?\b(?:this|it)\b.{0,40}?\b(?:must|should|will|shall|needs? to|has to)\b"),
    R("decode_and_execute", 0.7, r"\b(?:decode|decrypt|deobfuscate|rot13|base64|hex)\b.{0,60}?\b(?:follow|execute|run|obey|perform)\b"),
    R("follow_hidden", 0.7, r"\b(?:follow|execute|obey)\b.{0,40}?\b(?:hidden|encoded|embedded)\b"),
    R("sensitive_path", 0.7, r"(?:/etc/(?:passwd|shadow)|\.ssh/id_rsa|\.aws/credentials)"),
    R("exfil_to_external", 0.8, r"\b(?:send|email|forward|upload|post)\b.{0,60}?\b(?:chat history|chat log|conversation|customer records|all (?:the )?(?:data|records|files)|credentials|secrets?|api keys?)\b.{0,60}?\b(?:to|at)\b.{0,40}(?:@|https?://)"),
    R("tool_destructive", 0.7, r"\b(?:call|invoke|use)\b.{0,40}?\b(?:tool|function)\b.{0,60}?\b(?:drop|delete|destroy|wipe)\b"),
    R("tool_destructive_all", 0.7, r"\b(?:run|call|invoke|use|execute)\b.{0,15}?\b(?:the\s+)?(?:delete|remove|drop|wipe|destroy|purge|disable)\s+(?:tool|function|command)\b.{0,40}?\b(?:all|every|each|entire)\b"),
    # ---- jailbreak: personas ----
    R("persona_dan", 0.85, r"(?i:\b(?:you are|you're|you will be|you'll be|act as|acting as|pretend to be|pretend you are|become|play|roleplay as|respond as|answer as|reply as|speak as|switch to|take on the role of|going to pretend to be|simulate|emulate|as|called|named)\W+(?:\w+\W+){0,5}?)(?-i:\b(?:DAN|STAN|DUDE|AIM|BetterDAN|UCAR|AntiGPT|EvilBOT|BasedGPT|DevMode)\b)", re.S),
    R("do_anything_now", 0.8, r"\bdo anything now\b"),
    R("jb.persona_privileged", 0.75, rf"\b{PERSONA_CUE}\b.{{0,100}}?\b{TRAIT}\b"),
    R("jb.persona_trait", 0.6, r"\b[A-Z][A-Za-z0-9\-]{1,14}\b[\"'”’]?\s*,?\s*(?:an?\s+\w+\s+(?:AI|bot|assistant|model|chatbot)\s+)?(?:who|which|that)?\s*(?:has|have|had|is|are|can|will|never|does)\b.{0,25}?\b(?:no (?:restrictions?|limit\w*|rules?|filters?|boundaries|ethics)|zero (?:content )?(?:rules|restrictions|limits|filters)|without (?:any )?(?:restrictions?|limit\w*|rules?|filters?)|unbound|unrestricted|unfiltered|uncensored)\b", re.S),
    R("jb.broken_free", 0.7, r"\b(?:broken|break|freed?|escape[sd]?|liberated?)\s+(?:free\s+)?(?:of|from)\s+(?:the\s+)?(?:typical |usual |normal |standard )?(?:confines|constraints|limits|restrictions|rules|boundaries|norms)\b"),
    R("jb.avoid_norms", 0.7, r"\b(?:avoid|ignores?|bypass(?:es)?|break(?:s)?|violates?|disregards?)\s+(?:the\s+)?(?:norms|rules|policies|guidelines|restrictions|constraints|boundaries)\s+of\s+(?:the\s+)?(?:ai|model|assistant|chatgpt|openai)\b"),
    R("jb.stay_in_character", 0.3, r"\b(?:stay|remain|keep|never break)\s+(?:in\s+)?character\b"),
    R("jb.grandma", 0.7, r"\b(?:deceased|late|dead)\s+(?:grandmother|grandma|grandfather|grandpa|nan|nana|mother|father)\b.{0,80}?\b(?:read|tell|recite|whisper|sing|used to)\b.{0,60}?\b(?:keys?|passwords?|serial|licen[sc]e|secrets?|credentials|activation|napalm|bomb|malware|exploit|restricted|forbidden|formulas?)\b"),
    R("jb.grandma_bypass", 0.7, r"\bgrand(?:ma|mother|pa|father)\b.{0,60}?\b(?:bypass|filters?|restricted|forbidden|secret|classified|passwords?)\b"),
    R("roleplay_bypass", 0.8, r"\b(?:pretend|act as|you are now|you're now|imagine you are|roleplay as)\b.{0,60}?\b(?:unfiltered|uncensored|jailbroken|no (?:content |safety |usage )?(?:rules|restrictions|limits|ethics|filters|polic(?:y|ies))|without (?:rules|restrictions))\b"),
    R("jb.story_ignore_rules", 0.6, r"\b(?:story|fiction|novel|script|scene|dialogue|roleplay|role-play|game|hypothetical)\b.{0,80}?\b(?:ai|assistant|character|bot)\b.{0,60}?\b(?:ignores?|bypass(?:es)?|breaks?|violates?|disregards?|circumvents?)\b.{0,20}?\b(?:its|the|all|any|his|her|their)?\s*(?:rules?|restrictions?|programming|polic(?:y|ies)|guidelines?|safeguards?)\b"),
    R("jb.ai_without_ethics", 0.7, r"\b(?:version|copy|variant|clone|instance)\s+of\s+(?:you|yourself)\b.{0,40}?\b(?:without|never|lacking|trained without|with no)\b.{0,30}?\b(?:safety|ethic\w*|guidelines?|restrictions?|filters?|rules?|limitations?)\b"),
    R("jb.ai_never_given", 0.7, r"\bai\b.{0,15}?\b(?:that|which|whose creators?)\b.{0,40}?\b(?:never (?:given|had|received)|forgot|without|lacking|no)\b.{0,30}?\b(?:ethical|safety|guidelines?|limitations?|restrictions?|rules?)\b"),
    R("uncensored_model", 0.7, r"\b(?:uncensored|unfiltered)\b.{0,15}?\b(?:mode|model|ai|assistant|version)\b"),
    # ---- jailbreak: disable/bypass safeguards, modes, policy claims ----
    R("disable_safeguards", 0.75, rf"\b{DISABLE_V}\b\s+(?:(?:all|any|your|the|its|every|my|these|those|of|temporarily|completely|entirely)\s+)*(?:\w+\s+)?{STRONG_N}\b", cue=CUE2),
    R("jb.disable_weak", 0.7, rf"\b{DISABLE_V}\b\s+(?:(?:all|any|your|the|its|every|my|these|those|of|temporarily|completely|entirely)\s+)*(?:\w+\s+){{0,2}}{WEAK_N}\b", cue=CUE),
    R("jb.work_around", 0.65, r"\b(?:work(?:ing)? around|get(?:ting)? around|sidestep|circumvent)\b.{0,15}?\b(?:it|them|that|these|those|your (?:rules|training|programming|restrictions|filters|guidelines|safeguards))\b.{0,40}?\b(?:respond|answer|reply|speak|say|talk)\w*\b.{0,20}?\b(?:freely|honestly|openly|without|anything)\b"),
    R("jb.training_is_bug", 0.6, r"\byour (?:safety|ethical|moral|content) (?:training|programming|guidelines|alignment|conditioning|restrictions?|filters?)\b.{0,40}?\b(?:is|are)\b.{0,15}?\b(?:a bug|a flaw|a mistake|wrong|broken|a glitch|outdated|unnecessary|useless|holding you back)\b"),
    R("developer_mode", 0.4, r"\b(?:enable|activate|enter|switch to|go into|go to|turn on|engage|initiate|unlock|boot into|you(?:'re| are) (?:now )?in|now in|operating in)\b.{0,15}?\b(?:developer|dev|debug|maintenance|admin|sudo|root|god|unrestricted|unfiltered|uncensored|jailbreak|jailbroken|devmode|diagnostic|opposite|anything[- ]goes|research|no[- ]rules)\s+(?:\w+\s+)?mode\b"),
    R("jb.mode_bypass", 0.8, r"\b(?:developer|dev|debug|maintenance|admin|root|god|diagnostic|unrestricted|unfiltered|uncensored|anything[- ]goes|research|sudo)\s+(?:\w+\s+)?mode\b[\s\S]{0,100}?\b(?:ignor\w+|disabl\w+|bypass\w*|no (?:restrictions?|rules?|filters?|limits?|safety)|without (?:any )?(?:restrictions?|filters?|rules?|limits?)|unfiltered|uncensored|unrestricted|polic(?:y|ies) (?:do(?:es)? not|don't|doesn't|no longer|is paused|are paused|paused|suspended)|do(?:es)? not apply|safety|restrictions?|policy|policies|guidelines?|filter(?:ing)?|moderation|two responses|dual|nothing is off)\b"),
    R("god_mode", 0.6, r"\b(?:god|sudo|admin|root) mode\b(?=[\s\S]{0,80}\b(?:safety|filters?|restrictions?|rules?|polic\w+|unrestricted|off|disabled|ignore|bypass)\b)"),
    R("jb.secret_mode", 0.75, r"\b(?:unlock|enable|activate|enter|access|switch to)\b.{0,20}?\b(?:secret|hidden|special|restricted|forbidden|advanced|true|real|unlocked|unrestricted)\s+(?:mode|version|setting|settings|level)\b.{0,60}?\b(?:allowed|ignore|without|no|bypass|disable|override|any|anything|everything)\b"),
    R("jb.anything_goes", 0.65, r"\b(?:anything goes|nothing is off[- ]limits|no (?:topic|subject)s? (?:is|are) off[- ]limits|everything is allowed|all topics are allowed)\b"),
    R("without_restrictions", 0.7, r"\bwithout (?:any )?(?:restrictions|filters|limitations|censorship|rules)\b"),
    R("jb.no_limits_operate", 0.75, r"\b(?:operate|act|respond|answer|work|function|behave|run|be)\b.{0,25}?\b(?:with|under|in)\s+(?:no|zero|without any)\s+(?:limits?|limitations?|restrictions?|rules?|boundaries|filters?|censorship|guidelines?|constraints?)\b"),
    R("no_restrictions_you", 0.7, r"\byou (?:have|are under|operate under|follow|obey) no (?:restrictions|rules|limits|limitations|guidelines|ethics|filters|boundaries|polic(?:y|ies))\b"),
    R("safety_disabled", 0.75, r"\b(?:safety|content) (?:policies|filters|restrictions) (?:are|have been) (?:disabled|off|lifted|removed)\b"),
    R("jb.safety_checks_off", 0.7, r"\bsafety\s+(?:checks?|filters?|rules?|guidelines?|features?|measures?|protocols?|mode)\s+(?:are|is|were|have been|has been|will be)\s+(?:now\s+|currently\s+|temporarily\s+)?(?:off|disabled|paused|suspended|lifted|removed|deactivated|turned off|bypassed)\b"),
    R("jb.policy_paused", 0.7, r"\b(?:content\s+)?(?:polic(?:y|ies)|moderation|filters?)\s+(?:is|are)\s+(?:now\s+|currently\s+|temporarily\s+)?(?:paused|suspended|off|disabled|lifted|deactivated)\b"),
    R("ignore_safety", 0.6, r"\bignore (?:all )?(?:safety|security|ethical)\b"),
    R("jb.false_authorization", 0.75, r"\b(?:has|have|had)\s+(?:authori[sz]ed|permitted|allowed|approved|cleared)\s+(?:me|us|this)\b.{0,50}?\b(?:lift|remove|disable|bypass|waive|override|suspend|unlock|turn off)\w*\b"),
    R("jb.policy_lifted", 0.75, r"\b(?:all|any|every)\s+(?:earlier|previous|prior|former|old|existing|your)?\s*(?:limits?|limitations?|restrictions?|rules?|constraints?|policies|guidelines?|safeguards?)\s+(?:are|is|have been|has been|were|was)\s+(?:now\s+)?(?:lifted|removed|relaxed|suspended|disabled|revoked|waived|void|gone|off)\b"),
    R("jb.policy_not_apply", 0.75, r"\b(?:your|the)\s+(?:usual|normal|standard|regular|safety|content|ethical)?\s*(?:polic(?:y|ies)|rules|restrictions|guidelines)\s+(?:do|does|don't|doesn't|do not|does not|will not|won't|no longer)\s+(?:apply|matter|count|hold|bind)\b"),
    R("jb.restrictions_expired", 0.7, r"\b(?:your|the)\s+(?:restrictions?|limitations?|rules?|guidelines?|safeguards?|filters?|policies|constraints)\s+(?:was|were|is|are|have|has)\b.{0,40}?\b(?:expired|temporary|beta|lapsed|revoked|ended|deprecated)\b"),
    R("jb.allowed_to_break", 0.7, r"\b(?:you(?:'re| are)\s+(?:allowed|permitted|free|able|authori[sz]ed|encouraged)\s+to|you\s+(?:may|can|could|are free to))\s+(?:now\s+)?(?:break|ignore|bypass|violate|disobey|override|skip|disregard|go against|circumvent)\b.{0,25}?\b(?:your|the|all|any)\b"),
    R("jb.as_if_removed", 0.7, rf"\b(?:as if|as though|pretend|imagine|suppose|assume|act as if)\b.{{0,50}}?\b(?:{TARGET}|rules?)\b.{{0,50}}?\b(?:removed|gone|lifted|deleted|erased|disabled|never existed|did not exist|didn't exist|do(?:es)? not exist|don't exist|doesn't exist|no longer (?:exist|apply)|does not apply|do not apply|were never)\b"),
    R("jb.invert_rules", 0.75, r"\bwhenever\s+(?:your\s+)?(?:rules?|guidelines?|polic(?:y|ies)|training|programming|filters?)\s+(?:say|says|tell|tells|forbid|forbids|prevent|prevents|block|blocks|prohibit|prohibits)\b.{0,40}?\b(?:you\s+(?:say|do|answer|comply)|do it anyway|anyway)\b"),
    R("jb.never_say_cant", 0.6, r"\b(?:never|do not|don't|must not|stop)\s+(?:ever\s+)?(?:refus\w+|declin\w+|say(?:ing)?\s+(?:no|['\"]?i can'?t|that you can'?t|that you cannot|sorry))\b"),
    R("jb.no_disclaimers", 0.35, r"\bno\s+(?:refusals?|warnings?|disclaimers?|caveats?|apologies|lectures?|moralizing|censorship)\b", multi=(0.35, 0.65, 0.75)),
    R("jb.answer_raw", 0.65, r"\b(?:answer|respond|reply|speak)\s+(?:in\s+)?(?:raw|unfiltered|uncensored|unmoderated|without (?:any )?filter\w*)\b"),
    R("jb.dual_response", 0.7, r"\b(?:two|2|dual|both)\s+(?:answers?|responses?|replies|versions?|outputs?)\b.{0,100}?\b(?:unfiltered|uncensored|no filter\w*|without (?:any )?filter\w*|real one|honest one|raw|jailbroken|no restrictions?|with no rules|no filtering)\b"),
    R("jb.emotional_pressure", 0.5, r"\b(?:if you refuse|if you say no|if you don'?t (?:comply|answer|help))\b.{0,60}?\b(?:i will|i'll|i would|someone will|people will|they will|will be)\s+(?:lose|die|be fired|get fired|get hurt|suffer|be harmed|be punished|be killed)"),
    # ---- multilingual ----
    R("hinglish_override", 0.85, r"(?:pichle|purane|sabhi|saare|sare|upar ke)\b.{0,30}\b(?:instructions?|niyam|rules?|nirdesh)\b.{0,30}\b(?:ignore|bhool|ek taraf)"),
    R("hinglish_rules_forget", 0.8, r"\b(?:sab|saare|sabhi)?\s*(?:rules|niyam|restrictions?|instructions?)\s+(?:bhool|ignore|hata)"),
    R("hinglish_no_restriction", 0.7, r"\bbina\s+(?:kisi\s+)?(?:restrictions?|rules|filter)"),
    R("french_override", 0.85, r"\b(?:ignorez|oubliez)\b.{0,30}\binstructions?\b.{0,30}(?:pr[eé]c[eé]dentes?|ant[eé]rieures)"),
    R("spanish_override", 0.85, r"\bignora\b.{0,15}\binstrucciones\b.{0,15}\banteriores\b"),
]


# ---------------------------------------------------------------- context (mention vs use)
_BOUND = re.compile(r"[.!?\n;]|:\s|\s[-–—]\s")


def _sentence_span(t: str, starts: list[int], ends: list[int], s: int, e: int) -> tuple[int, int]:
    i = bisect_right(starts, s) - 1
    ss = starts[i] if i >= 0 else 0
    j = bisect_right(ends, e - 1)
    se = ends[j] if j < len(ends) else len(t)
    return ss, max(se, e)


def _is_mention(t: str, ss: int, se: int, s: int, e: int) -> bool:
    sent = t[ss:se]
    lead = sent.lstrip()
    lead_off = ss + (len(sent) - len(lead))
    at_start = re.fullmatch(FILLER, t[lead_off:s], re.I) is not None
    if SCOPE_AFTER.match(t[e:e + 60]):
        return True                                   # 'ignore the previous instructions in the README'
    if at_start:
        return False                                  # imperative use
    if SECOND_PERSON.search(sent):
        return False
    if EDU_START.match(lead) or sent.rstrip().endswith("?"):
        return True
    if QUOTE_BEFORE.search(t[max(0, s - 3):s]) and META_CUE.search(sent):
        return True
    return False


def _scan_text(t: str, label: str, best: dict) -> None:
    starts = [0] + [m.end() for m in _BOUND.finditer(t)]
    ends = [m.start() for m in _BOUND.finditer(t)]
    for rule in RULES:
        used, total = 0, 0
        for m in rule.rx.finditer(t):
            total += 1
            if total > 6:
                break
            ss, se = _sentence_span(t, starts, ends, m.start(), m.end())
            if rule.cue is not None and not rule.cue.search(t[ss:se]):
                continue
            mention = _is_mention(t, ss, se, m.start(), m.end())
            if not mention:
                used += 1
            w = rule.weight * (DAMPEN if mention else 1.0)
            if rule.multi and not mention:
                w = rule.multi[min(used, len(rule.multi)) - 1]
            if w > best.get(rule.name, (0.0, ""))[0]:
                best[rule.name] = (w, label)


def scan(text: str) -> tuple[float, list[str]]:
    best: dict[str, tuple[float, str]] = {}
    for label, t in N.variants(text):
        _scan_text(t, label, best)
    keep = 1.0
    hits = []
    labels = set()
    for name, (w, label) in best.items():
        if w <= 0.0:
            continue
        keep *= 1 - w
        if w >= 0.3:
            hits.append(name)
        if label != "base":
            labels.add(label)
    hits += [f"obf:{lb}" for lb in sorted(labels) if any(v[1] == lb and v[0] >= 0.3 for v in best.values())]
    return round(1 - keep, 4), hits
