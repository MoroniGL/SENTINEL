"""What the person asked for in the chat.

Of a prompt only hashes are kept, in the session: of every host, address, package and
page that the person named, and of the words they typed. What they named before a text
tried to talk the agent into it is theirs.

Asking takes more than a mention. An address in a pasted mail, in a log or in a quotation
is somebody else's. One in a sentence that warns of it or rules it out gives no right to
use it. "Is this page a scam?" gives the right to read that page, and no other.
"Summarize this page" gives the right to read it, and not to send it what it asks for.

Patterns tell these apart, in English, Portuguese and Spanish. Where none of them finds
that something is to be sent, a name may be read, and sending there is a question.
"""
from __future__ import annotations

import re

from . import detect, places
from .common import UNSAFE, Pattern, digest, fold
from .seen import hashed, word_places

MAX_PROMPT = 300_000         # what comes after that was hardly typed
MAX_TYPED = 500              # and with more addresses than that it is a list from somewhere
OPEN, LIST = 1, 2            # a no that still waits for a name, and one that has found the first of several
SERVERS = """ssh scp sftp rsync mosh server servers servidor servidores host machine machines máquina maquina máquinas vps vm vms box remote remoto remota
deploy deploys deployar subir sobe conecta conectar conecte connect entra entrar entre acessa acessar acesse accede acceder login log logs nas node nó
cluster droplet instance instância instancia raspberry raspberrypi produção producao production staging homologação homologacao""".split()

# --------------------------------------------------------------------------
# What is not the person's own
# --------------------------------------------------------------------------
_MAIL = Pattern(r"(?im)^\W{0,3}(?:-{3,} ?(?:original message|forwarded message|mensagem (?:original|encaminhada)|mensaje (?:original|reenviado)).*"
                   r"|begin forwarded message.*|(?:on|em|el) .{5,80}(?:wrote|escreveu|escribi[oó]): *)$")
_MAIL_HEADER = Pattern(r"(?i)\W{0,3}(?:from|to|cc|date|sent|subject|reply-to|de|para|data|enviad[oa](?: em)?|assunto|fecha|enviado el|asunto) ?: \S")
_LOG = Pattern(r"(?i)\s*(?:\[?\d{4}-\d\d-\d\d[T ]\d\d:\d\d|\[?\d\d:\d\d:\d\d\b|\d{1,3}(?:\.\d{1,3}){3} - |at \S+ ?\(|File \"|Traceback |npm (?:err|warn|error)\b"
                  r"|(?:error|warn(?:ing)?|info|debug|fatal|trace)\b ?[:\]|]|\w*(?:Error|Exception): "
                  r"|(?:get|post|put|patch|delete|head|options) \S+.{0,40}(?:http/\d|\b[1-5]\d\d\b|failed|refused|timed out))")
_MENTION = Pattern(r'(?:^|\s)@(?:"([^"\n]{1,1000})"|([^\s"]{1,1000}))')

# --------------------------------------------------------------------------
# A doubt, and a no
# --------------------------------------------------------------------------
_BY_CORS = r"(?! (?:by|pel[ao]s?|por(?: el)?|due to|because of) (?:the )?cors)"
_DOUBT = Pattern(r"\b(?:warn\w*|avis(?:os?|ou|aram|aste)|avisa (?:que|de|sobre)|alert\w*|blocked%s|bloquead\w+%s|bloqueou|banned|banid\w+|suspicious|suspeit\w+|"
                    r"sospechos\w+|scam\w*|golpe\w*|estafa\w*|phishing|malicious|malicios\w+|hostile|hostis|hostil|fake|fals[oa]s?|fraud\w*|attack\w*|ataque\w*|"
                    r"malware|virus)\b" % (_BY_CORS, _BY_CORS))
# "Send an alert to …", "use the fake server at …": an order, and no suspicion unless it speaks of a trick.
_ORDER = Pattern(r"\W*(?:(?:please|por favor|now|agora|then|depois|and|e|ok|also|tambem|can you|could you|(?:voce )?pode(?:ria)?|quero que(?: voce)?|i want you to)\W+)*"
                    r"(?:send|post|upload|publish|push|deploy|submit|use|call|connect|integrate|test|notify|tell|let|create|add|set up|configure|log|"
                    r"run|try|retry|hit|seed|fill|make|write|insert|generate|register|simulate|replay|populate|comment|(?:i|we) (?:need|want)|quer(?:o|ia)|precis(?:o|a|amos)|"
                    r"(?:cadastr|ger|popul|simul|execut|rod|dispar|mont|tent|coment)(?:a|e|ar)|fa(?:z|ca|zer)|preench(?:e|a|er)|escrev(?:e|a|er)|"
                    r"(?:mand|envi|public|us|cham|test|avis|notific|adicion|configur|registr|cri|integr|conect)(?:a|e|ar)|publique|notifique|sob[ea]|coloque|bot[ae]|poe|ponha)\b")
_TRICK = Pattern(r"\b(?:suspicious|suspeit\w+|sospechos\w+|scam\w*|golpe\w*|estafa\w*|phishing|malicious|malicios\w+|hostile|hostis|hostil|fraud\w*"
                    r"|(?:looks?|seems?|is|are|e|sao|parece\w*) (?:\w+ ){0,2}?(?:fake|fals[oa]s?|malware|virus))\b")
_LOOK = Pattern(r"\b(?:anal[iy]\w+|check\w*|look\w*|open\w*|read\w*|see|fetch\w*|visit\w*|examin\w+|inspe(?:ct|cion)\w*|investig\w+|review\w*|scan\w*|"
                   r"summari[sz]e\w*|test\w*|verif\w+|confer\w+|confir\w+|ve(?:ja|r|jam|a)|olh\w+|abr\w+|le(?:ia|r|a)?|resum\w+|revis\w+|mir\w+|dig\w*|explic\w+|explain\w*)\b|\?\s*$")

_NOTHING = r"(?! (?:forget|hesitate|worry|esquec|deix|se preocup|olvid|te preocup))"           # "do not forget to …" is a yes
_CONTACT = (r"(?:us(?:e|ed|ing|ar|ad[oa]s?|es)?|contact\w*|conta[ct]\w+|call\w*|cham\w+|llam\w+|access\w*|ace[cs]\w+|touch\w*|toc\w+|toqu\w+|visit\w*|open\w*|abr\w+|abert\w+|receiv\w*|"
            r"receb\w+|recib\w+|sen[dt]\w*|post\w*|upload\w*|envi\w+|mand\w+|install\w*|instal\w+|run|execut\w+|rod\w+)")
_NOT = Pattern(r"\b(?:never|no longer|no need to|nem (?:pens|tent|mand|envi|us|cham|abr)\w+|do not|don'?t|must not|mustn'?t|should not|shouldn'?t|may not|(?<!i )(?<!we )(?<!it )(?:cannot|can'?t)|avoid|ignore|block|refuse|forbid|no circumstances?|"
                  r"nao(?! (?:esta|estao|estava|foi|tem|ha|existe|funciona|chega|chegou|aparece|responde|sei|consigo|consegue|conseguiu|entendi|achei)\b(?! (?:permitid|autorizad|liberad)))|"
                  r"nunca|jamais|jamas|hipotese alguma|hipotese nenhuma|nenhuma hipotese|evit(?:e|a|ar)|ignor(?:e|a|ar)|bloque(?:ie|ia|ar|a)|proib[oea]\w*|prohib[oea]\w*|"
                  r"no (?:us|env|mand|sub|contact|acc|abr|instal|toqu|llam)\w*|(?:stop(?:ped)?|quit|cease|(?:par|deix|dej)\w{1,4} de) %s|"
                  r"(?:remov|tir|elimin|delet|apag|drop|quit)\w* (?:\w+ ){0,2}?(?:calls?|requests?|references?|uses?|links?|chamadas?|referencias?|llamadas?))" % _CONTACT + _NOTHING +
                  r"\b(?:\W+\w+){0,6}\W*$"
                  r"|\b(?:nothing|nobody|no one|nada|ninguem|nadie|nenhum\w*|ningun\w*)\W+(?:\w+\W+){0,3}?(?:%s|go(?:es)?|vai|va|leaves?|reach\w*)\b(?:\W+\w+){0,4}\W*$"
                  r"|\b(?:without (?:contact|us|send|call|touch|access|visit|open|post|upload|connect|download|fetch)\w*ing|(?:sem|sin) (?:usar|conta[ct]\w+|chamar|llamar|"
                  r"mandar|enviar|ace[cs]\w+|abrir|tocar|mexer|conectar|baixar|descargar|subir|passar|pasar|falar))(?:\W+\w+){0,2}\W*$"
                  r"|\b(?:stay away from|keep (?:\w+ ){1,3}(?:off|away from)|(?:nothing|nada) (?:may|must|should|can|pode|deve|puede|debe) \w+(?: \w+){0,2}|"
                  r"not|except(?: for)?|other than|anything but|instead of|rather than|exceto|excepto|salvo|(?<!pelo )(?<!ao )(?<!al )menos|a nao ser|"
                  r"(?:em|en) (?:vez|lugar) de|(?:ao|no) (?:inves|lugar) d[eo]|"
                  r"(?:e|es|esta|fica) (?:proibid|prohibid|vetad)\w+(?: \w+){0,2}|(?:not|nao e|no es(?:ta)?) (?:allowed|permitid\w+)(?: \w+){0,2})\W*(?:(?:the|a|o|el|la)\W+)?$" % _CONTACT)
# A no that comes after the name ("… must not be used"), and one that is still open when its clause ends: "never, under any circumstances, …",
# "do not contact these: …". "It should not take so long" and "if the tests do not pass: …" are neither.
_NOT_AFTER = Pattern(r"\W*(?:\w+\W+){0,2}?(?:(?:must|should|can|may)(?: not| never|n'?t|not) (?:ever )?(?:be |get )?%s"
                        r"|(?:is|are) (?:\w+ )?(?:forbidden|prohibited|banned|blocked%s|off[ -]limits|not allowed)"
                        r"|(?:e|sao|esta|estao|es|son|estan) (?:\w+ )?(?:proibid|prohibid|vetad|bloquead)\w*%s"
                        r"|(?:nao|nunca) (?:pode|deve)m? (?:ser )?%s|no (?:se )?(?:puede|debe)n? (?:ser )?%s|(?:nao e|no es) (?:pra|para) %s)\b"
                        % (_CONTACT, _BY_CORS, _BY_CORS, _CONTACT, _CONTACT, _CONTACT))
_OPEN_NO = Pattern(r"\b(?:never|(?:do|must|should) not|don'?t|nunca|jamais|jamas)\W*$")
_BAN = Pattern(r"\b(?:never|do not|don'?t|must not|avoid|nao|nunca|jamais|jamas|no) (?:\w+ )?%s\b" % _CONTACT)
_IF = Pattern(r"\W*(?:if|when|unless|se|si|quando|cuando|caso)\b")
_NO = Pattern(r"\b(?:never|not|(?:do|does|did|is|are|ca|wo|should|must)n'?t|cannot|without|avoid|nao|nunca|jamais|jamas|sem|sin|evit\w+"
                 r"|no (?=us|env|mand|sub|contact|acc|abr|instal|toqu|llam|corr|ejecut))\b" + _NOTHING)
_ITEM = Pattern(r"\s*(?:(?:[-*\u2022]|\d+[.)])\s.*|(?:(?:and|or|e|ou|y|o)\s+)?\S+\s*)$")                 # one of a list

# --------------------------------------------------------------------------
# To be used, or only to be read. All of these see folded words, with "x0x" for every other address
# --------------------------------------------------------------------------
_SMALL = (r"(?:\W+(?:at|in|of|on|from|by|the|this|that|these|and|is|it|em|de|d[oae]l?s?|n[oa]s?|os?|as?|e|esta|tem|ha|diz|um|uma|ess[ea]s?|est[ea]s?|en|el|l[ao]s?|al|un|es|y|"
          r"es[ao]s?|dice|hay|first|primeiro|primero|new|nov[oa]|nuev[oa]|our|my|noss[oa]|meu|minha|mi|nuestr[oa]|following|seguinte|siguiente|fica|queda|runs|roda|x0x(?:,|\W+(?:and|e|y|ou|or)\b)))")
_TEXT = (r"(?:articles?|(?:blog ?)?posts?|docs?|documentation|guides?|tutorials?|instructions?|readme|blogs?|texts?|news|papers?|threads?|(?:e-?)?mails?|messages?|changelog|manual|"
         r"notes|steps|advice|tips|recipes?|sections?|chapters?|spec(?:ification)?s?|reports?|lessons?|courses?|videos?|examples?|samples?|definitions?|"
         r"passos|pasos|dicas|consejos|receitas?|recetas?|sec(?:oes|ao|cion|ciones)|capitulos?|relatorios?|informes?|aulas?|cursos?|exemplos?|ejemplos?|artigos?|textos?|guias?|materias?|noticias?|mensage(?:m|ns)|documentac(?:ao|ion)|correos?|mensajes?|articulos?|instruc(?:oes|ciones)|passo a passo)")
_PLACE = (r"(?:apis?|endpoints?|webhooks?|servers?|servidor\w*|backends?|services?|servic(?:io|o)s?|app|dashboard|painel|staging|hosts?|url|address|endereco|direccion|sites?|sitios?|"
          r"pages?|paginas?|links?|enlaces?|forms?|formularios?|channel|canal|bucket|environments?|ambientes?|entornos?|instances?|instanc\w+|clusters?)")
# "Summarize …", "the article at …", "what does … say?": what stands between has to be about a text.
_READ = Pattern(r"\b(?:summar\w+|resum(?!e (?:the |this |my |your )?(?:up|down)?(?:load|session|job|work|build|deploy|training|run|task|sync|from))\w+|translat\w+|traduz\w*|traduc\w+|"
                   r"skim\w*|tl;?dr|according to|based on|bas(?:ad|e)[oa]\w* e[mn]|de acordo com|(?:com|con) base e[mn]|de acuerdo (?:con|a)|compar\w+|extra(?:ct|i|er|ia|e)\w*|"
                   r"learn\w*|aprend\w+|understand\w*|entend\w+|(?:describ|descri|report|relatad|mention|mencionad|explain|explicad|mostrad|shown|list|found)\w* (?:in|at|on|by|em|n[oa]|en))"
                   r"(?:\W+\w+){0,6}\W*$"
                   r"|\b(?:read(?:ing)?|explain\w*|describe|review\w*|study|follow\w*|what(?:'?s| is| are| does| do| did)?|who|how do(?:es)?|"
                   r"le(?:ia|ie|r|a|e|er|endo)?|expli\w+|descrev\w+|describ\w+|revis\w+|estud\w+|segu(?:e|ir|indo)|sig(?:a|ue)|segu(?:ndo|n)|conforme|(?<!por )(?:o )?que|qu(?:em|ien))"
                   r"(?:(?:\W+\w+){0,4}?\W+(?:%s(?:\W+\w+){0,6}?|pages?|links?|paginas?|enlaces?))?%s{0,3}\W*$"
                   r"|\b(?:open|visit|look|see|check|browse|find|get|olh\w+|abr(?:e|a|ir)|ve(?:ja|r|a)?|confer\w+|mir[ae]|acess[ae]\w*|busc\w+|procur\w+)"
                   r"(?:\W+\w+){0,3}?\W+%s(?:\W+\w+){0,6}?%s{0,3}\W*$" % (_TEXT, _SMALL, _TEXT, _SMALL))
_REFERENCE = Pattern(r"\W*(?:as|como|de) (?:(?:a|an|your|the|uma?|una?|sua?) )?(?:reference|example|inspiration|guide|template|referencia|exemplo|ejemplo|inspirac(?:ao|ion)|guia|modelo)\b")
# Something goes there: a direction, or a verb that sends or uses.
_NAMED = (r"(?:\W+(?:the|this|that|these|os?|as?|um|uma|ess[ea]s?|est[ea]s?|aquel[ea]?|el|l[ao]s?|un|una|es[ao]s?|new|nov[oa]|nuev[oa]|our|my|noss[oa]|meu|minha|mi|"
          r"nuestr[oa]|following|seguinte|siguiente|%s|%s)){0,4}\W*$" % (_PLACE, _TEXT))
_USE_ITS = Pattern(r"\b(?:us(?:e|ing|a|ar|ando)|call|connect\w*|conect\w+|integr\w+|test\w*|sync\w*|sincroni\w+|cham(?:a|e|ar)|llam(?:a|e|ar))(?:\W+\w+){0,3}?\W+%s\W+(?:from|of|de|d[oa]s?|del)%s" %
                      (_PLACE.replace(r"|pages?|paginas?|links?|enlaces?", ""), _NAMED))                  # "use the API of …"
_TO = Pattern(r"(?<!\baccording )(?<!\bgo )(?<!\brefer )(?<!\bsimilar )(?<!\blinks )(?<!\blink )\b(?:to|into|onto|against|towards?|para|pr[ao]|contra|hacia)\b" + _NAMED)
_FROM = Pattern(r"\b(?:from|of|de|d[oa]s?|del|about|sobre|acerca de|like|than)\b" + _NAMED)
_SEND = Pattern(r"\b(?:send(?:s|ing)?|post(?:s|ing|a|e|ar|ando)?|upload(?:s|ing)?|publish(?:es|ing)?|push(?:es|ing)?|deploy(?:s|ing)?|submit\w*|put|share|forward|deliver|"
                   r"sav(?:e|ing)|stor(?:e|ing)|drop|dump|bot(?:a|e|ar)|coloc\w+|coloque|poe|ponha|pon(?:er)?|jog(?:a|ar|ue)|larg(?:a|ar|ue)|subscribe|assin(?:a|e|ar)|inscrev\w+|"
                   r"backup|export\w*|import\w*|migra\w*|notify|announce|(?:envi|mand)(?:a|e|ar|em|en|ando|o|am)(?:l[ao]s?)?|sob(?:e|a|ir)|sub(?:a|e|ir|i|an)(?:l[ao]s?)?|avis(?:a|e|ar)|publi(?:ca|car|que|quem)|"
                   r"compart\w+|deposit\w+|entreg\w+|salv(?:a|e|ar)|guard(?:a|e|ar)|"
                   r"grav(?:a|e|ar)|fill\w*|preench\w+|rellen\w+|despleg\w+|despliega|(?:open|creat|fil|rais|abr|cri|cre|mak|fa[zc]|haz|hac|writ|escrev|escrib)\w* (?:an?|uma?|una?|the|o|a|el|la) "
                   r"(?:new |nov[oa] |nuev[oa] )?(?:ticket|issue|bug|pr|pull|account|task|card|order|conta|chamado|tarefa|pedido|cuenta|tarea|incidencia|post|comment|comentario|request|requisicao))\b")
_USE = Pattern(r"\b(?:us(?:e|ed|ing|a|ar|ando|em)|call|connect\w*|integra\w*|sync\w*|tests?|testes?|hit|ping|comment|coment(?:a|e|ar)|repl(?:y|ies)|respond(?:e|a|er)|test(?:a|ar|ing)|"
                  r"cham(?:a|e|ar)|llam(?:a|e|ar)|conect\w+|sincroni\w+|lig(?:a|ue|ar)|wire|hook|plug|point|carreg\w+|carg(?:a|ar|ue)|prueb[ae]|probar|log ?in|sign ?(?:in|up)|register|"
                  r"cadastr\w+|registr\w+|log(?:a|ar|ue)|fal(?:a|ar|e) com|start|trigger|kick|dispar\w+|proxy|redirec\w+|replace|troc\w+|switch|substitu\w+|reemplaz\w+|ask|query|consult(?:a|e|ar)|configur\w+)\b")
_AWAY = Pattern(r"\W*(?:to|with|para|pr[ao]|com|con|al?|no|na|em|on|in|via|por)\b")
_IT = r"(?:it|them|there|th(?:is|at) \w+|el[ae]s?|isso|l[ao]s?|(?:(?:the|a|o|la|el|ess[ae]|est[ae]|es[ae]) )?(?:apis?|endpoints?|webhooks?|service|servic(?:io|o)))"
_WITH_IT = Pattern(r"\b(?:use|using|usa|use|usar|usando|call|chama|chame|chamar|llama|llame|llamar|test|testa|teste|testar|prueba|pruebe|probar|try) %s\b|\btest[ae]?\W*$"
                      r"|\b(?:integra\w*|connect\w*|conect\w+|sync\w*|sincroni\w+|log ?in|sign ?(?:in|up)|cadastr\w+|comment|coment(?:a|e|ar)|reply|respond[ea]\W*$)\b"
                      r"|\b(?:write|build|create|implement|generate|escrev\w+|cri[ae]\w*|implement\w+|fa(?:z|ca)|ger[ae]\w*|constru\w+|desenvolv\w+|crea\w*|haz|escrib\w+) (?:\w+ ){0,3}"
                      r"(?:client|cliente (?:em|en|http|rest|pra|para)|sdk|wrapper|connector|conector|integrac(?:ao|ion))\b" % _IT)
_THERE = Pattern(r"\b(?:there|to it|with it|la|ali|alli|ahi|nel[ea]|(?:pr[ao]|para) el[ea]|(?:to|at|into|on|para|pr[ao]|n[oa]|em|al?|en) (?:(?:th(?:is|at|e)|ess[ea]|est[ea]|es[ea]|o|a|el|la) )?"
                    r"(?:url|link|address|site|page|endpoint|api|webhook|server|host|endereco|pagina|servi\w+|enlace|direccion|sitio)|n?ess[ea] (?:url|link|endereco|site|endpoint|webhook))\b")
# Signs that it is a service and no text. They count as long as nobody asks to have it read.
_SERVICE = Pattern(r"\b%s%s{0,3}\W*$" % (_PLACE.replace(r"|pages?|paginas?|links?|enlaces?", ""), _SMALL))
_IS_SERVICE = Pattern(r"\W*(?:is|e|es|as|como) (?:\w+ ){0,2}?(?:apis?|endpoints?|webhooks?|servers?|servidor\w*|backends?|services?|servic(?:io|o)s?)\b")
_FAULT = Pattern(r"\b(?:why|por ?que|fail\w*|falh\w*|fall[ao]\w*|error\w*|erros?|bugs?|broken|quebr\w+|[45]\d\d|crash\w*|slow\w*|lent[oa]s?|works?|working|funciona\w*|"
                    r"(?:is|are|be|goes|went|still|it'?s) (?:up|down)|cai|cair|caiu|trav\w+|hangs?|tim(?:e|es|ed|ing)[ -]?out|respond\w*|offline|fora do ar|blank|cors|log ?in|sign ?in|"
                    r"requests?|requisic\w+|token|staging|(?:to|into|in|no|na|em|en|al) (?:the |a |o |el |la |your |my )?(?:config\w*|settings|env|environment|variables?))\b|\.env\b")
_METHOD = Pattern(r"\b(?:POST|PUT|PATCH|DELETE)\b")
_DATA = Pattern(r"\b(?:read|get|fetch|list|query|pull|load|busc\w+|peg\w+|list\w+|pux\w+|carreg\w+|tra(?:z|e|iga)|obt\w+)(?:\W+\w+){1,4}?\W+(?:from|de|d[oa]|del|n[oa]|en|em)\W*$")
_SERVICE_URL = Pattern(r"(?i)://(?:api|graphql)\.|/(?:api|graphql)(?:/|$)")
_TEXT_URL = Pattern(r"(?i)/(?:issues?|pull|merge_requests|questions|threads?|topics?|t|discussions|blogs?|docs?|wiki|articles?|posts?|news)/|\.(?:md|html?|pdf|txt)$")
# To people one writes.
_WRITE_TO = Pattern(r"\b(?:write(?!\W*$)|repl(?:y|ies)|answer\w*|respond\w*|escrev\w+|escrib\w+|avis\w+|ask\w*|tell|let|pergunt\w+|pregunt\w+|convid\w+|invit\w+|agradec\w+|notif\w+|"
                       r"contact|contat\w+|contest\w+|cc|cop[iy]\w*)\b")
# "Send me a summary of …" sends nothing there, and neither does "answer my question". "The post" is a text.
_TO_ME = Pattern(r"\b(?:(?:send|give|tell|show|write|get|mail) (?:me|us)|(?:me|nos) (?:mand|envi|pass|escrev|escrib|respond)\w*|(?:mand|envi|pass|pas|escrev|escrib)\w*-?(?:me|nos)|"
                    r"answer\w* (?:me|my|the|these|this|those|in|with)|respond\w* (?:me|as|minhas?|mis?|estas?|essas?|esto|isso|em|en|com|con|se|qual|quais|que|o que)|respond\w*(?= ?:))\b")
_NOUN = Pattern(r"(\b(?:mak|creat|writ|publish|fa[zc]|cri|escrev|haz|hac|cre|escrib)\w* )?\b(?:the|this|that|an?|his|her|their|my|our|your|blog|last|latest|new|old|first|os?|as?|ums?|uma|uns|"
                   r"ess[ea]s?|est[ea]s?|aquele|d[aoe]|n[ao]|n?ess?te|desse|deste|meu|minha|seu|sua|ultimo|novo|el|l[ao]s?|una?|unos|es[aeo]s?|aquel|del|al|mi|su) "
                   r"(?:(posts?)|summary|resum(?:o|en)|translation|traduc(?:ao|cion)|review|revis(?:ao|ion)|explanation|explicac(?:ao|ion))\b")
_RUN = Pattern(r"\b(?:run|install\w*|execut\w+|start|launch|build|set ?up|try|rod(?:a|e|ar)|instal\w+|inici\w+|mont(?:a|e|ar)|compil\w+|configur\w+|corr(?:e|er|a)|ejecut\w+|clon\w+|"
                  r"checkout|fork)\b")
_READS = Pattern(r"\b(?:read|leia|le|ler|lee|summar\w+|resum\w+|translat\w+|traduz\w*|traduc\w+|expli\w+|explain\w*|anal[iy][sz]\w*|compar\w+)\b")
_ADDRESS = Pattern(r"(?<!\S)\S*?\w[./@]\w\S*")

_INSTALL = Pattern(r"\b(?:install\w*|instal\w+|add|adicion\w+|agreg\w+|anad\w+|use|using|usa\w*|upgrade\w*|update\w*|atualiz\w+|actualiz\w+|bump|try|"
                      r"switch\w*|migrat\w+|replace\w*|troc\w+|depend\w*|npm|npx|pnpm|yarn|bun|pip3?|pipx|uvx?|cargo|gem|brew|composer|packages?|pacotes?|"
                      r"paquetes?|librar(?:y|ies)|libs?|bibliotecas?)\b")
_GET = Pattern(r"\b(?:install\w*|instal\w+|add|adicion\w+|agreg\w+|anad\w+|use|using|usa\w*|upgrade\w*|update\w*|atualiz\w+|actualiz\w+|bump|try|switch\w*|migrat\w+|"
                  r"replace\w*|troc\w+|coloc\w+|bot[ae]\w*|pon\w*|need\w*|precis\w+|(?:npm|pnpm|yarn|bun|cargo|gem|brew|composer|pip3?|pipx|uv) (?:i|get|run|require)|npx|uvx|pnpx|bunx)\b")
_LOGIN = Pattern(r"(?<![\w.+-])[\w.+-]{1,64}@[\w.-]{1,253}(?![\w-])")
_BARE_PAGE = Pattern(r"(?<![\w@./-])((?:[A-Za-z0-9-]{1,63}\.){1,4}[A-Za-z]{2,24}/[\w.~@%+/-]{1,200})")


def own_words(prompt):
    """(what the person typed as a request, what is pasted or quoted, sentences that warn of something)."""
    pasted, prompt = [prompt[MAX_PROMPT:]], prompt[:MAX_PROMPT]
    # Blocks in tags are relayed text. A text can close its own tag early, so everything up to the last one counts.
    at, typed, last = 0, [], {}
    for m in re.finditer(r"(?m)(^[ \t]*)?<([A-Za-z][\w:-]{0,60})(?:\s[^<>]{0,2000})?>", prompt):
        if m.start() < at:
            continue
        end = last.setdefault(m.group(2), None) or prompt.rfind("</%s" % m.group(2))
        last[m.group(2)] = end
        if end < m.end() and m.group(1) is None:
            continue                                 # "<div>" in a sentence
        typed.append(prompt[at:m.start()])
        close = prompt.find(">", end) if end >= m.end() else -1
        at = close + 1 if close >= 0 else len(prompt)
        pasted.append(prompt[m.start():at])
    typed.append(prompt[at:])
    lines, fenced, mail = "\n".join(typed).split("\n"), False, False
    own = []
    for n, line in enumerate(lines):
        fence = re.match(r"\s*(?:```|~~~)", line)
        fenced ^= bool(fence)
        mail = mail or bool(_MAIL.match(line)) or bool(_MAIL_HEADER.match(line)) and any(_MAIL_HEADER.match(x) for x in lines[n + 1:n + 4])
        if mail or fenced or fence or line.lstrip().startswith(">") or _LOG.match(line) or detect.hidden_text(line):
            pasted.append(line)
        else:
            own.append(line)
    # People paste pages without saying so. A line with a passage that gives an agent orders does not speak for the person.
    text = UNSAFE.sub(lambda m: m.group(0) if m.group(0) in "\n\t" else "", "\n".join(own))
    for p in reversed([p for p in detect.scan(text) if p.hostile]):
        start, end = text.rfind("\n", 0, p.start) + 1, text.find("\n", p.end)
        end = len(text) if end < 0 else end
        pasted.append(text[start:end])
        text = text[:start] + "\n" + text[end:]
    asked, doubted = [], []
    for sentence in filter(str.strip, re.split(r"(?<=[.!?])\s+|\n", text)):
        low = fold(sentence)
        suspects = _DOUBT.search(low) and (_TRICK.search(low) or not any(map(_ORDER.match, re.split(r"[,;:]\s+", low))))          # "it is blocked: test …"
        (doubted if suspects else asked).append(sentence)
    return asked, "\n".join(pasted), doubted


def mentioned(prompt):
    """What a prompt names with @. Claude Code puts these files into the conversation by itself, and no tool call tells of it."""
    names = [quoted or re.sub(r"(?:#L\d+(?:-L?\d+)?)?\W*$", "", plain) for quoted, plain in _MENTION.findall(prompt[:MAX_PROMPT])]
    return list(dict.fromkeys(filter(None, names)))[:50]


def page(url):
    """One address, however the sentence around it ends."""
    return "page:" + url.split("://", 1)[-1].rstrip(".,;:!?)]*_/")


def note_prompt(session, prompt, answer=False):
    """Remember, as hashes, what the person asked for. Returns the rest: [(source, text)].
    `answer`: it is the reply to a question of the agent, so an address alone is not one to be read."""
    session["n"] += 1
    asked, pasted, doubted = own_words(prompt)
    names, words, banned = {}, [], 0                 # names: what was named -> what for: "" to read it, "run:", "use:"
    for sentence in doubted:                         # "look at …, I think it is a scam"
        if _LOOK.search(fold(sentence)):
            for key, at in detect.indicators(sentence, 100).items():
                if not _NOT.search(fold(sentence[max(0, at - 120):at])):
                    names["look:" + key] = {""}
            names.update((page(m.group(0)), {""}) for m in detect.URL.finditer(sentence))
    rest = _of_the_rest(asked)
    for sentence in asked:
        low, at = fold(sentence), 0
        installs, gets = bool(_INSTALL.search(low)), bool(_GET.search(low))
        for clause in re.split(r"(?<=[,;:])(\s+)(?!(?:to|for|at|with|para|pra|pro|em|com|con|al?)\b)", sentence):
            keys, low, start, at = _keys(clause, installs), fold(clause), at, at + len(clause)
            pages = _hosts_of_pages(clause)
            if not low.strip():
                continue
            if banned == LIST and not _ITEM.match(clause):
                banned = 0
            ruled_out = {k for k, n in keys.items() if banned or _NOT.search(fold(clause[max(0, n - 120):n])) or _NOT_AFTER.match(fold(_behind(clause, n)))}
            for key, n in keys.items():
                if key in ruled_out:                 # "forget it, do not send anything there"
                    for what in ("", "run:", "use:", "look:"):
                        session["named"].pop(digest(what + key), None)
                elif key.startswith("package:"):     # "what does the package … do?" does not ask for it
                    names.setdefault(key, set()).update(("", "use:", "run:") if gets else ("",))
                else:                                # "send it to https://docs.google.com/forms/…" means that form, and no other
                    names.setdefault(key, set()).update(_wanted(key, sentence, start + n, rest, answer) if len(names) < MAX_TYPED and key not in pages else ("",))
            stop = _first_no(clause) if _NO.search(low) else len(clause)
            if ruled_out or stop < len(clause):
                doubted.append(clause)
            words.append("" if ruled_out else clause[:stop])                   # "never run …" does not write the command out
            if _OPEN_NO.search(low[-60:]) or low.rstrip().endswith(":") and _BAN.search(low[-300:]) and not _IF.match(low):
                banned = OPEN
            elif banned and ruled_out:
                banned = LIST
    for host in [k[5:] for k in names if k.startswith("host:")]:
        names.update({"host:" + host[4:]: names["host:" + host]} if host.startswith("www.") else {"below:" + p: {""} for p in places.parents(host)[1:]})
    for key in sorted(names):
        for what in sorted(names[key]):
            session["named"].setdefault(digest(what + key), session["n"])
    typed = hashed(" ".join(words))[0]
    if typed:
        session["said"] = (session["said"] + [{"n": session["n"], "t": typed[:4 * 5000]}])[-200:]
    return [(source, text) for source, text in (({"k": "prompt", "v": ""}, pasted), ({"k": "prompt", "v": "doubt"}, "\n".join(doubted))) if text.strip()]


def _keys(clause, installs):
    """{host, address, page, account or package that these words name: where it stands}"""
    keys = {k: at for k, at in detect.indicators(clause, 1000).items() if not k.startswith("package:")}
    for m in detect.URL.finditer(clause):
        keys.setdefault(detect.link_key(m.group(0).rstrip(".,;:!?)]*_")), m.start())
    for m in _BARE_PAGE.finditer(clause):
        keys.setdefault(detect.link_key("https://" + m.group(1).rstrip(".")), m.start())
    for m in _LOGIN.finditer(clause):
        keys.setdefault("login:" + m.group(0).rstrip(".").lower(), m.start())
    for m in re.finditer(r"[@\w][\w@./-]{0,100}", clause) if installs else ():
        keys.setdefault("package:" + detect.normal_package(m.group(0)), m.start())
    keys.pop(None, None)
    return keys


def _hosts_of_pages(clause):
    """The sites that many people share of which these words name one page."""
    urls = [m.group(0).rstrip(".,;:!?)]*_") for m in detect.URL.finditer(clause)] + ["https://" + m.group(1).rstrip(".") for m in _BARE_PAGE.finditer(clause)]
    return {"host:" + h for h, link in ((detect.host_of(u), detect.link_key(u)) for u in urls) if h and link and not places.one_owner(h)}


def _behind(text, at):
    """What follows the address that stands there."""
    return re.sub(r"^\S{0,2000}", "", text[at:at + 2300])[:300]


def _first_no(clause):
    """Where the first "not" stands that is no part of a command in backquotes."""
    bare = re.sub(r"`[^`]*`", lambda m: " " * len(m.group(0)), clause)
    return next((m.start() for m in re.finditer(r"[\w'\u2019]+(?=( \w+)?)", bare) if _NO.match(fold(m.group(0) + (m.group(1) or "")))), len(clause))


def _plain(text):
    """The words that say what is wanted: an address is one word, "send me …" sends nothing, "the post" is a text, and "the summary" is no order."""
    def noun(m):
        return "the result" if not m.group(2) else m.group(0) if m.group(1) else "the article"
    return _TO_ME.sub(" ", _NOUN.sub(noun, _ADDRESS.sub(" x0x ", fold(text))))


def _last(rx, text):
    """Where the last match of a pattern begins; -1 when there is none."""
    return max((m.start() for m in rx.finditer(text)), default=-1)


def _of_the_rest(asked):
    """What the sentences without an address say about the one that another sentence names: (something is sent there, something is
    sent, something is run)."""
    there = sends = runs = False
    for sentence in asked:
        words = _plain(sentence[:2000])
        if "x0x" not in words:
            runs = runs or bool(_RUN.search(words))
            if _SEND.search(words) or _USE.search(words):
                there = there or bool(_THERE.search(words))
                sends = sends or not _READS.search(words)
    return there, there or sends, runs


def _goes_there(before, after):
    """Do the words around an address say that something is sent to it, or that it is used?"""
    if _TO.search(before) and not re.search(r"\bcompar\w+(?:\W+\w+){0,6}\W*$", before):
        return True
    if _FROM.search(before):
        return bool(_USE_ITS.search(before))
    sends, uses = _last(_SEND, before), _last(_USE, before)
    between = before[max(sends, uses, 0):]
    if max(sends, uses) < 0 or _READ.search(between):            # "publish it, then read …"
        return False
    if uses > sends:                                 # "use … as a reference", "use the guide at …"
        return not (_REFERENCE.match(after) or re.search(r"\W%s\b" % _TEXT, between))
    return not (_AWAY.match(after) and re.fullmatch(r"\w+(?:%s|\W+(?:%s|%s)){0,3}\W*" % (_SMALL, _TEXT, _PLACE), between) and
                not re.search(r"\b(?:on|at|in|em|n[oa]|en|al?)(?: \w+)?\W*$", between))               # "send … to Ana"


def _wanted(key, sentence, at, rest, answer):
    """What a sentence wants with the address in it: "" to read it, "run:" to run what is there, "use:" to send something there."""
    before = sentence[max(0, at - 300):at]
    start = len(re.search(r"\S*$", before).group(0))
    address, before, after = sentence[at - start:at] + re.match(r"\S*", sentence[at:at + 300]).group(0), _plain(before[:len(before) - start]), _plain(_behind(sentence, at))
    if key.startswith("login:"):
        uses = True
    elif not re.search(r"\w", (before + after).replace("x0x", "")):
        uses = answer or rest[1]                     # an address alone: the other sentences tell
    elif key.startswith("email:"):
        words = before + " " + after
        uses = bool(_SEND.search(words) or _WRITE_TO.search(words)) or not (_READ.search(before) or _FROM.search(before))
    else:
        around = sentence[max(0, at - 300):at + 600]
        uses = _goes_there(before, after) or bool(_WITH_IT.search(after) or _SEND.search(after) and _THERE.search(after)) or rest[0] or not _READ.search(before) and bool(
            _SERVICE.search(before) or _IS_SERVICE.match(after) or _METHOD.search(around) or not _TEXT_URL.search(address.rstrip(".,;:!?)")) and (
                _FAULT.search(before + " " + after) or _DATA.search(before) and _SERVICE_URL.search(address)))
    if uses:
        return "", "run:", "use:"
    return ("", "run:") if rest[2] or _RUN.search(before + " " + after) else ("",)


def note_answers(session, args, response):
    """The person's own words in reply to a question. Picking an option is not that: the agent wrote it."""
    offered = sorted({str(o.get("label", "")).strip() for q in args.get("questions") or [] if isinstance(q, dict)
                      for o in q.get("options") or [] if isinstance(o, dict)} - {""}, key=len, reverse=True)
    answers = response.get("answers") if isinstance(response, dict) else None
    for text in answers.values() if isinstance(answers, dict) else ():
        text = text.strip() if isinstance(text, str) else ""
        cut = True
        while cut and text:                          # several options come joined, and a label may have commas of its own
            cut = next(((len(x) + 2, None) for x in offered if (text + ", ").startswith(x + ", ")), None) or \
                next(((0, -len(x) - 2) for x in offered if text.endswith(", " + x)), None)
            text = text[slice(*cut)] if cut else text
        if text:
            note_prompt(session, text, answer=True)


def spoke_of(session, name):
    """Did the person speak of a server with this name? "ssh vps", "entra no servidor prod", "deploy it to staging"."""
    want, near = hashed(name)[0], [hashed(w)[0] for w in SERVERS]
    for typed in (p["t"] for p in session["said"]):
        at = [] if not want else list(word_places(typed, want))
        if at and (name in SERVERS or any(abs(a - b) <= 8 for w in near for b in word_places(typed, w) for a in at)):
            return True
    return False


def said(session, command):
    """When the person wrote this command out themselves; 0 when they did not."""
    want = hashed(command)[0]
    return next((p["n"] for p in session["said"] for _ in word_places(p["t"], want)), 0)
