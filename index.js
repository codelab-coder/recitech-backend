/**
 * ReciTech Marketplace API v5 — PoC controlada
 * Mantém arquitetura de arquivo único e pagamentos exclusivamente simulados.
 * Ver GUIA_ReciTech_v5.md para configuração, backup e testes.
 */
require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const crypto = require("crypto");

const app = express();

const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI || process.env.MONGO_URI;
const JWT_SECRET = process.env.JWT_SECRET;
const ALLOW_REAL_COLLECTION = process.env.POC_ALLOW_REAL_COLLECTION === "true";
const FEE_RATE = Number(process.env.POC_FEE_RATE ?? "0"); // fração: 0.01 = 1%; apenas simulação
const allowedOrigins = new Set((process.env.CORS_ORIGINS || "https://recitech-mvp.netlify.app").split(",").map(s => s.trim()).filter(Boolean));
if (!JWT_SECRET || JWT_SECRET.length < 32) throw new Error("Configure JWT_SECRET com pelo menos 32 caracteres aleatórios.");
if (!Number.isFinite(FEE_RATE) || FEE_RATE < 0 || FEE_RATE > 1) throw new Error("POC_FEE_RATE inválida.");
app.disable("x-powered-by");
// Render: use TRUST_PROXY_HOPS=1 somente se houver exatamente um proxy confiável.
if(process.env.TRUST_PROXY_HOPS){const hops=Number(process.env.TRUST_PROXY_HOPS);if(!Number.isInteger(hops)||hops<1||hops>3)throw new Error("TRUST_PROXY_HOPS inválido");app.set("trust proxy",hops);}

if (!MONGODB_URI) {
  console.warn("⚠️ MONGODB_URI/MONGO_URI não configurada.");
}

app.use(cors({ origin: (origin, cb) => cb(null, !origin || allowedOrigins.has(origin)), credentials: false }));
app.use((req, res, next) => {
  if (req.headers.origin && !allowedOrigins.has(req.headers.origin)) return res.status(403).json({ success:false, error:"Origem não autorizada" });
  res.set("Cache-Control", "no-store");
  res.set("X-Content-Type-Options", "nosniff");
  next();
});
// Limite em memória, adequado a uma instância piloto; para escala, usar armazenamento compartilhado.
const buckets = new Map();
setInterval(() => { const now=Date.now(); for (const [key, v] of buckets) if (v.until <= now) buckets.delete(key); }, 60000).unref();
const throttle = (group, max, windowMs) => (req,res,next) => {
  const key = group + ":" + req.ip;
  const now = Date.now();
  let value = buckets.get(key);
  if (!value || value.until <= now) {
    if (!buckets.has(key) && buckets.size >= 10000) return res.status(429).json({success:false,error:"Limite temporário de solicitações"});
    value = {count:0, until:now+windowMs}; buckets.set(key,value);
  }
  if (++value.count > max) {res.set("Retry-After",String(Math.ceil((value.until-now)/1000)));return res.status(429).json({success:false,error:"Muitas tentativas. Aguarde e tente novamente."});}
  next();
};
app.use(throttle("api", 600, 60000));
app.use(["/login","/register","/forgot-password","/reset-password"], throttle("auth", 15, 600000));
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true, limit: "10mb" }));

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

const TIPOS_USUARIO = [
  "pessoa_fisica",
  "condominio",
  "cooperativa",
  "empresa",
];

const TIPOS_MATERIAL = [
  "plástico",
  "pet",
  "papel",
  "papelão",
  "metal",
  "alumínio",
  "vidro",
  "orgânico",
  "eletrônico",
  "borracha",
  "madeira",
  "têxtil",
];

const STATUS_NEGOCIACAO = [
  "aguardando_pagamento",
  "pagamento_aprovado",
  "em_coleta",
  "em_transporte",
  "finalizado",
  "cancelado",
];

// Espelha o coletaMode do OfertaColetaBox no frontend:
//   "comprador" -> o próprio comprador retira o material, sem custo adicional
//   "proposta"  -> o comprador oferece um valor para quem for buscar o material
const COLETA_MODES = ["comprador", "proposta"];

// Ciclo de vida da oferta de coleta, independente do status da negociação.
const STATUS_COLETA = [
  "nao_aplicavel", // coletaMode === "comprador"
  "coleta_pendente_aceite", // proposta enviada, aguardando o vendedor
  "coleta_aceita",
  "coleta_recusada",
];

const FORMAS_PAGAMENTO = ["dinheiro", "pix", "escrow"];
const MOTIVOS_DENUNCIA = [
  "Spam",
  "Golpe / Fraude",
  "Material inexistente",
  "Assédio",
  "Conteúdo inadequado",
  "Preço abusivo",
  "Dados falsos",
];

const sanitize = (value) =>
  String(value ?? "")
    .replace(/<[^>]*>/g, "")
    .replace(/[<>"'&]/g, "")
    .trim();

const isEmail = (value) =>
  /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || "").trim());

const digits = (value) => String(value || "").replace(/\D/g, "");

const isCPF = (value) => {
  if (!/^[0-9.\-\s]+$/.test(String(value ?? ""))) return false;
  const d = digits(value);
  if (d.length !== 11 || /^(\d)\1+$/.test(d)) return false;
  for (const n of [9,10]) {
    const sum = d.slice(0,n).split("").reduce((a,x,i)=>a+Number(x)*(n+1-i),0);
    const check = (sum*10)%11%10;
    if (check !== Number(d[n])) return false;
  }
  return true;
};
// Aceita CNPJs numéricos e alfanuméricos (12 caracteres + 2 DVs numéricos).
const normalizeCNPJ = value => String(value ?? "").toUpperCase().replace(/[.\/\-\s]/g,"");
const isCNPJ = value => {
  const d=normalizeCNPJ(value);
  if(!/^[A-Z0-9]{12}[0-9]{2}$/.test(d) || /^(\d)\1+$/.test(d)) return false;
  for(const n of [12,13]){
    const weights=n===12?[5,4,3,2,9,8,7,6,5,4,3,2]:[6,5,4,3,2,9,8,7,6,5,4,3,2];
    const mod=weights.reduce((sum,w,i)=>sum+w*(d.charCodeAt(i)-48),0)%11;
    if((mod<2?0:11-mod)!==Number(d[n])) return false;
  }
  return true;
};
const documentFor = u => u.tipoUsuario === "pessoa_fisica" ? u.cpf : u.cnpj;
const verified = u => Boolean(u && u.documentoVerificadoEm && documentFor(u) && u.documentoVerificado === documentFor(u) && (u.tipoUsuario === "pessoa_fisica" ? isCPF(u.cpf) : isCNPJ(u.cnpj)));
const displayName = u => u?.nomeEmpresa || u?.nomeCompleto || u?.nomeFantasia || "Usuário";
const assertDocAvailable = async (doc, exclude) => {
  if (!doc) return;
  const exists = await User.exists({$or:[{cpf:doc},{cnpj:doc},{documentoUnico:doc}], ...(exclude ? {_id:{$ne:exclude}} : {})});
  if (exists) throw httpError(409,"Documento já cadastrado. Contate o responsável pela PoC.");
};
const httpError = (status,message) => Object.assign(new Error(message),{status});
const money = n => Number(n.toFixed(2));
const kg = n => Number(n.toFixed(3));
const validQuantity = n => Number.isFinite(n) && n > 0 && n <= 999999 && kg(n) === n;
const transaction = async work => {
  const session = await mongoose.startSession();
  try { let result; await session.withTransaction(async()=>{result=await work(session);}); return result; }
  finally { await session.endSession(); }
};

const isValidObjectId = (value) => mongoose.Types.ObjectId.isValid(value);

const signToken = (user) =>
  jwt.sign(
    {
      sub: user._id.toString(),
    },
    JWT_SECRET,
    { expiresIn: "12h", algorithm:"HS256" }
  );

const publicUser = (user, own = false) => {
  if (!user) return null;
  return {
    _id:user._id, tipoUsuario:user.tipoUsuario, nomeCompleto:user.nomeCompleto,
    nomeEmpresa:user.nomeEmpresa, nomeFantasia:user.nomeFantasia, descricao:user.descricao,
    cidade:user.cidade, areaAtuacao:user.areaAtuacao, horarioAtendimento:user.horarioAtendimento,
    fotoPerfil:typeof user.fotoPerfil==="string" && /^data:image\/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(user.fotoPerfil) ? user.fotoPerfil : "", verificado:verified(user),
    empresaVerificada:verified(user) && user.tipoUsuario !== "pessoa_fisica",
    ...(own ? {email:user.email, telefone:user.telefone, documentoCadastrado:Boolean(documentFor(user))} : {}),
    kgTotal:Number(user.kgConfirmado || 0), kgSimulado:Number(user.kgSimulado || 0),
    totalNegociacoes:Number(user.negociacoesConfirmadas || 0), negociacoesSimuladas:Number(user.negociacoesSimuladas || 0),
    notaMedia:Number(user.notaMediaPoc || 0), criadoEm:user.createdAt
  };
};

const calculateDistanceKm = (lat1, lon1, lat2, lon2) => {
  if ([lat1,lon1,lat2,lon2].some(v=>v==null || !Number.isFinite(Number(v)))) {
    return null;
  }

  const R = 6371;
  const dLat = ((Number(lat2) - Number(lat1)) * Math.PI) / 180;
  const dLon = ((Number(lon2) - Number(lon1)) * Math.PI) / 180;

  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos((Number(lat1) * Math.PI) / 180) *
      Math.cos((Number(lat2) * Math.PI) / 180) *
      Math.sin(dLon / 2) ** 2;

  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
};

const getBadge = (kg = 0) => {
  if (kg >= 2000) return "lenda";
  if (kg >= 1000) return "campeao";
  if (kg >= 500) return "top";
  if (kg >= 100) return "ativo";
  return "iniciante";
};

const parsePositive = value => { const n=parseNonNegative(value); return n!==null && n>0?n:null; };

// Usado na oferta de coleta: 0 é um valor válido (ex.: coleta simbólica/gratuita
// oferecida por quem não é o comprador direto), então não pode usar parsePositive.
const parseNonNegative = (value) => {
  if (typeof value !== "number" && (typeof value !== "string" || !/^[0-9]+(?:\.[0-9]+)?$/.test(value.trim()))) return null;
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? n : null;
};

const asyncRoute = (handler) => (req, res, next) =>
  Promise.resolve(handler(req, res, next)).catch(next);

// -----------------------------------------------------------------------------
// Schemas
// -----------------------------------------------------------------------------

const userSchema = new mongoose.Schema(
  {
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
      index: true,
    },
    passwordHash: {
      type: String,
      required: true,
      select: false,
    },

    tipoUsuario: {
      type: String,
      enum: TIPOS_USUARIO,
      default: "pessoa_fisica",
    },

    nomeCompleto: { type: String, trim: true, maxlength: 120 },
    nomeFantasia: { type: String, trim: true, maxlength: 80 },
    nomeEmpresa: { type: String, trim: true, maxlength: 120 },

    documentoUnico: { type: String, unique: true, sparse: true },
    documentoVerificado: { type: String, default: "" }, // preenchido SOMENTE pelo operador, no banco
    documentoVerificadoEm: { type: Date, default: null },
    pocAceiteEm:{type:Date,default:null},
    kgConfirmado: {type:Number,default:0}, kgSimulado:{type:Number,default:0},
    negociacoesConfirmadas:{type:Number,default:0}, negociacoesSimuladas:{type:Number,default:0},
    notaMediaPoc:{type:Number,default:0},
    cpf: { type: String, default: "" },
    cnpj: { type: String, default: "" },
    telefone: { type: String, default: "" },
    cidade: { type: String, default: "", maxlength: 80 },

    descricao: { type: String, default: "", maxlength: 300 },
    horarioAtendimento: { type: String, default: "", maxlength: 100 },
    areaAtuacao: { type: String, default: "", maxlength: 120 },

    fotoPerfil: { type: String, default: "" },

    verificado: { type: Boolean, default: false },
    empresaVerificada: { type: Boolean, default: false },

    kgTotal: { type: Number, default: 0 },
    totalNegociacoes: { type: Number, default: 0 },
    notaMedia: { type: Number, default: 0 },

    resetTokenHash: { type: String, default: "" },
    resetTokenExpires: { type: Date, default: null },
  },
  { timestamps: true }
);

const materialSchema = new mongoose.Schema(
  {
    tipo: {
      type: String,
      enum: TIPOS_MATERIAL,
      required: true,
      index: true,
    },
    quantidade: { type: Number, required: true, min: 0 },
    quantidadeInicial: { type: Number, required: true, min: 0 },

    preco: { type: Number, required: true, min: 0 },
    precoNegociavel: { type: Boolean, default: true },

    descricao: { type: String, default: "", maxlength: 500 },
    fotoBase64: { type: String, default: "" },

    latitude: Number,
    longitude: Number,

    modoOperacao: {type:String,enum:["simulado","real"]}, // ausente = legado, somente simulação
    disponivel: { type: Boolean, default: true, index: true },

    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
  },
  { timestamps: true }
);

const negotiationSchema = new mongoose.Schema(
  {
    materialId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Material",
      default: null,
    },

    vendedorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },

    compradorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },

    vendedorEmail: String,
    compradorEmail: String,

    tipo: String,
    quantidade: { type: Number, required: true, min: 0 },

    precoPorKg: { type: Number, required: true, min: 0 },
    valorTotal: { type: Number, required: true, min: 0 },
    taxaPlataforma: { type: Number, default: 0 },
    taxaPercentual: {type:Number,default:0},
    versaoFluxo: Number, // registros antigos ficam somente leitura
    modoOperacao: {type:String,enum:["simulado","real"]},
    pagamentoSimulado: {type:Boolean,default:true},
    compradorNome: String, vendedorNome: String,
    precoStatus: {type:String,enum:["pendente","aceito"],default:"aceito"},
    versaoOfertaColeta:{type:Number,default:0},
    coletaAguardando: {type:String,enum:["comprador","vendedor",null],default:null},
    pesoColetado: {type:Number,min:0,default:null},
    valorMaterialConfirmado:{type:Number,default:null},
    taxaConfirmadaSimulada:{type:Number,default:null},
    confirmacaoComprador: {type:Boolean,default:false},
    confirmacaoVendedor: {type:Boolean,default:false},
    finalizadoContabilizado: {type:Boolean,default:false},
    estoqueRestaurado: {type:Boolean,default:false},
    chavePedido: String,
    pedidoHash: String,

    precoProposto: { type: Number, default: null },

    formaPagamento: {
      type: String,
      enum: FORMAS_PAGAMENTO,
      default: "dinheiro",
    },

    status: {
      type: String,
      enum: STATUS_NEGOCIACAO,
      default: "aguardando_pagamento",
    },

    // ── Oferta de coleta ──
    // Componente econômico independente do preço do material (não altera
    // precoPorKg nem valorTotal). Ver OfertaColetaBox no frontend.
    coletaMode: {
      type: String,
      enum: COLETA_MODES,
      default: "comprador",
    },
    precoColetaProposto: { type: Number, default: null, min: 0 },
    precoColetaAceito: { type: Number, default: null, min: 0 },
    observacaoColeta: { type: String, default: "", maxlength: 200 },
    statusColeta: {
      type: String,
      enum: STATUS_COLETA,
      default: "nao_aplicavel",
    },

    avaliado: { type: Boolean, default: false },
  },
  { timestamps: true }
);

negotiationSchema.index({compradorId:1,chavePedido:1},{unique:true,partialFilterExpression:{chavePedido:{$type:"string"}}});
negotiationSchema.index({versaoFluxo:1,modoOperacao:1,status:1});
const chatSchema = new mongoose.Schema(
  {
    participants: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: "User",
      },
    ],
    marketplaceId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Material",
      default: null,
    },
    lastMessage: { type: String, default: "" },
    lastMessageAt: { type: Date, default: Date.now },
  },
  { timestamps: true }
);

const messageSchema = new mongoose.Schema(
  {
    chatId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Chat",
      required: true,
      index: true,
    },
    senderId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    text: {
      type: String,
      required: true,
      maxlength: 1000,
    },
  },
  { timestamps: true }
);

const reviewSchema = new mongoose.Schema(
  {
    negociacaoId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Negotiation",
      required: true,
    },
    vendedorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    autorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    modoOperacao: {type:String,enum:["simulado","real"]},
    nota: {
      type: Number,
      min: 1,
      max: 5,
      required: true,
    },
    comentario: {
      type: String,
      required: true,
      maxlength: 400,
    },
  },
  { timestamps: true }
);

const complaintSchema = new mongoose.Schema(
  {
    tipo: {
      type: String,
      enum: ["usuario", "anuncio"],
      required: true,
    },
    alvoId: {
      type: mongoose.Schema.Types.ObjectId,
      required: true,
    },
    autorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    motivo: String,
    detalhe: { type: String, maxlength: 500 },
    status: {
      type: String,
      enum: ["aberta", "em_analise", "resolvida"],
      default: "aberta",
    },
  },
  { timestamps: true }
);

const User = mongoose.model("User", userSchema);
const Material = mongoose.model("Material", materialSchema);
const Negotiation = mongoose.model("Negotiation", negotiationSchema);
const Chat = mongoose.model("Chat", chatSchema);
const Message = mongoose.model("Message", messageSchema);
const Review = mongoose.model("Review", reviewSchema);
const Complaint = mongoose.model("Complaint", complaintSchema);

// -----------------------------------------------------------------------------
// Auth middleware
// -----------------------------------------------------------------------------

const auth = asyncRoute(async (req, res, next) => {
  const header = req.headers.authorization || "";

  if (!header.startsWith("Bearer ")) {
    return res.status(401).json({
      success: false,
      error: "Token não informado",
    });
  }

  const token = header.slice(7);

  try {
    const payload = jwt.verify(token, JWT_SECRET,{algorithms:["HS256"]});

    const user = await User.findById(payload.sub);

    if (!user) {
      return res.status(401).json({
        success: false,
        error: "Usuário não encontrado",
      });
    }

    req.user = user;
    next();
  } catch {
    return res.status(401).json({
      success: false,
      error: "Token inválido ou expirado",
    });
  }
});

// -----------------------------------------------------------------------------
// Health
// -----------------------------------------------------------------------------

app.get("/", (req, res) => {
  res.json({
    success: true,
    name: "ReciTech Marketplace API",
    version: "5.0.0-poc",
    status: "online",
  });
});

app.get("/poc/config", auth, (req,res)=>res.json({success:true, permitirColetaReal:ALLOW_REAL_COLLECTION, taxaPercentual:FEE_RATE, pagamentoSimulado:true}));
app.get("/health", asyncRoute(async (req, res) => {
  res.json({
    success: mongoose.connection.readyState===1,
    api: "online",
    database:
      mongoose.connection.readyState === 1 ? "connected" : "disconnected",
    timestamp: new Date().toISOString(),
  });
}));

// -----------------------------------------------------------------------------
// Authentication
// -----------------------------------------------------------------------------

app.post(
  "/register",
  asyncRoute(async (req, res) => {
    const {
      email,
      password,
      tipoUsuario,
      nomeCompleto,
      nomeFantasia,
      documento,
      aceitePoc,
      telefone,
      cidade,
    } = req.body;

    if(aceitePoc!==true)throw httpError(400,"Confirme que compreendeu o modo de teste da PoC");
    const normalizedEmail = String(email || "").trim().toLowerCase();
    if(normalizedEmail.length>120)throw httpError(400,"Email muito longo");

    if (!isEmail(normalizedEmail)) {
      return res.status(400).json({
        success: false,
        error: "Email inválido",
      });
    }

    if (typeof password!=="string" || password.length < 8 || Buffer.byteLength(password)>72) {
      return res.status(400).json({
        success: false,
        error: "Senha deve ter ao menos 8 caracteres e no máximo 72 bytes",
      });
    }

    if (!TIPOS_USUARIO.includes(tipoUsuario)) {
      return res.status(400).json({
        success: false,
        error: "Tipo de usuário inválido",
      });
    }

    if (!String(nomeCompleto || "").trim()) {
      return res.status(400).json({
        success: false,
        error: "Nome ou razão social é obrigatório",
      });
    }

    const existing = await User.findOne({ email: normalizedEmail });

    if (existing) {
      return res.status(409).json({
        success: false,
        error: "Este email já está cadastrado",
      });
    }

    const doc = tipoUsuario === "pessoa_fisica" ? digits(documento) : normalizeCNPJ(documento);
    if(documento && !(tipoUsuario === "pessoa_fisica" ? isCPF(documento) : isCNPJ(documento))) throw httpError(400,"Documento inválido");

    if (doc) {
      const valid =
        tipoUsuario === "pessoa_fisica" ? isCPF(doc) : isCNPJ(doc);

      if (!valid) {
        return res.status(400).json({
          success: false,
          error:
            tipoUsuario === "pessoa_fisica"
              ? "CPF deve possuir 11 dígitos"
              : "CNPJ deve possuir 14 dígitos",
        });
      }
    }

    const passwordHash = await bcrypt.hash(String(password), 12);

    await assertDocAvailable(doc);
    const user = await User.create({
      email: normalizedEmail,
      passwordHash,
      pocAceiteEm:new Date(),
      tipoUsuario,
      nomeCompleto: sanitize(nomeCompleto),
      nomeFantasia: sanitize(nomeFantasia),
      nomeEmpresa: sanitize(nomeCompleto),
      cpf: tipoUsuario === "pessoa_fisica" ? doc : "",
      cnpj: tipoUsuario !== "pessoa_fisica" ? doc : "",
      telefone: digits(telefone),
      cidade: sanitize(cidade),
      ...(doc ? {documentoUnico:doc} : {}),
      verificado: false,
      empresaVerificada: false,
    });

    const accessToken = signToken(user);

    res.status(201).json({
      success: true,
      accessToken,
      user: publicUser(user, true),
    });
  })
);

app.post(
  "/login",
  asyncRoute(async (req, res) => {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (!isEmail(email) || !password) {
      return res.status(400).json({
        success: false,
        error: "Email e senha são obrigatórios",
      });
    }

    const user = await User.findOne({ email }).select("+passwordHash");

    if (!user) {
      return res.status(401).json({
        success: false,
        error: "Credenciais inválidas",
      });
    }

    const valid = await bcrypt.compare(password, user.passwordHash);

    if (!valid) {
      return res.status(401).json({
        success: false,
        error: "Credenciais inválidas",
      });
    }

    const accessToken = signToken(user);

    res.json({
      success: true,
      accessToken,
      user: publicUser(user, true),
    });
  })
);

// Recuperação por e-mail não está integrada: não crie tokens nem prometa envio.
app.post("/forgot-password", (req,res)=>res.status(503).json({success:false,error:"Recuperação automática indisponível na PoC. Procure o responsável pelo piloto."}));
app.post("/reset-password", (req,res)=>res.status(503).json({success:false,error:"Recuperação automática indisponível na PoC."}));

// -----------------------------------------------------------------------------
// User profile
// -----------------------------------------------------------------------------

app.get(
  "/user/profile",
  auth,
  asyncRoute(async (req, res) => {
    res.json({
      success: true,
      user: publicUser(req.user, true),
    });
  })
);

app.put(
  "/user/profile",
  auth,
  asyncRoute(async (req, res) => {
    const {
      nomeEmpresa,
      descricao,
      horarioAtendimento,
      areaAtuacao,
      cidade,
      fotoPerfil,
      cpf,
      cnpj,
      telefone,
    } = req.body;

    if (descricao && String(descricao).length > 300) {
      return res.status(400).json({
        success: false,
        error: "Descrição muito longa (máx. 300 caracteres)",
      });
    }

    if (telefone && digits(telefone).length < 10) {
      return res.status(400).json({
        success: false,
        error: "Telefone inválido",
      });
    }

    const individual = req.user.tipoUsuario === "pessoa_fisica";
    const incoming = individual ? cpf : cnpj;
    const wrong = individual ? cnpj : cpf;
    if (wrong && !/^\*+$/.test(String(wrong))) throw httpError(400,"Documento incompatível com o tipo de perfil");
    if (incoming !== undefined && incoming !== "" && !/^\*+$/.test(String(incoming))) {
      const doc = individual ? digits(incoming) : normalizeCNPJ(incoming);
      if (!(individual ? isCPF(incoming) : isCNPJ(incoming))) throw httpError(400,"Documento inválido");
      await assertDocAvailable(doc, req.user._id);
      if (doc !== documentFor(req.user)) {
        req.user.documentoVerificado = "";
        req.user.documentoVerificadoEm = null;
      }
      req.user[individual ? "cpf" : "cnpj"] = doc;
      req.user.documentoUnico = doc;
    }
    // Campo vazio significa manter o documento existente, nunca substituir por máscara.
    if(nomeEmpresa !== undefined && sanitize(nomeEmpresa)!==req.user.nomeEmpresa && req.user.documentoVerificadoEm){req.user.documentoVerificado="";req.user.documentoVerificadoEm=null;}
    for (const [key,value] of Object.entries({nomeEmpresa,descricao,horarioAtendimento,areaAtuacao,cidade})) {
      if (value !== undefined) req.user[key] = sanitize(value);
    }
    if (telefone !== undefined) req.user.telefone = digits(telefone);

    if (typeof fotoPerfil === "string") {
      // Limite simples para evitar documentos Mongo excessivamente grandes.
      if (fotoPerfil.length > 7 * 1024 * 1024) {
        return res.status(400).json({
          success: false,
          error: "Foto muito grande",
        });
      }
      if(fotoPerfil && !/^data:image\/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(fotoPerfil)) throw httpError(400,"Formato de foto não permitido");
      req.user.fotoPerfil = fotoPerfil;
    }

    req.user.verificado = verified(req.user);
    req.user.empresaVerificada = verified(req.user) && !individual;

    await req.user.save();

    res.json({
      success: true,
      user: publicUser(req.user, true),
    });
  })
);

app.get(
  "/user/:id/profile",
  auth,
  asyncRoute(async (req, res) => {
    if (!isValidObjectId(req.params.id)) {
      return res.status(400).json({
        success: false,
        error: "ID inválido",
      });
    }

    const user = await User.findById(req.params.id);

    if (!user) {
      return res.status(404).json({
        success: false,
        error: "Perfil não encontrado",
      });
    }

    res.json({
      success: true,
      user: publicUser(user),
    });
  })
);

// -----------------------------------------------------------------------------
// Marketplace
// -----------------------------------------------------------------------------

app.get(
  "/marketplace",
  auth,
  asyncRoute(async (req, res) => {
    const page = Math.max(1, Math.min(10000,Math.floor(Number(req.query.page)||1)));
    const limit = Math.min(50, Math.max(1, Math.floor(Number(req.query.limit) || 10)));

    const {
      tipo,
      verificado,
      precMax,
      qtdMin,
      q,
      lat,
      lon,
      raio,
    } = req.query;

    const filter = {
      disponivel: true,
      quantidade: { $gt: 0 },
    };

    if (tipo && tipo !== "todos") {
      if (!TIPOS_MATERIAL.includes(tipo)) {
        return res.status(400).json({
          success: false,
          error: "Tipo de material inválido",
        });
      }
      filter.tipo = tipo;
    }

    if (precMax !== undefined && precMax !== "") {
      const value = Number(precMax);
      if (Number.isFinite(value)) {
        filter.preco = { $lte: value };
      }
    }

    if (qtdMin !== undefined && qtdMin !== "") {
      const value = Number(qtdMin);
      if (Number.isFinite(value)) {
        filter.quantidade = { $gt:0, $gte: value };
      }
    }

    let materials = await Material.find(filter)
      .select("-fotoBase64")
      .sort({ createdAt: -1 })
      .populate(
        "userId",
        "nomeCompleto nomeEmpresa nomeFantasia tipoUsuario cpf cnpj documentoVerificado documentoVerificadoEm kgConfirmado kgSimulado notaMediaPoc negociacoesConfirmadas"
      )
      .lean();

    if (q) {
      const search = String(q).toLowerCase();

      materials = materials.filter((item) => {
        const seller = item.userId || {};

        return (
          String(item.tipo || "").toLowerCase().includes(search) ||
          String(item.descricao || "").toLowerCase().includes(search) ||
          String(seller.nomeCompleto || "").toLowerCase().includes(search) ||
          String(seller.nomeEmpresa || "").toLowerCase().includes(search)
        );
      });
    }

    const userLat = Number(lat);
    const userLon = Number(lon);
    const maxDistance = Number(raio);

    if (
      lat != null && lon != null && raio != null &&
      Number.isFinite(userLat) && Math.abs(userLat)<=90 &&
      Number.isFinite(userLon) && Math.abs(userLon)<=180 &&
      Number.isFinite(maxDistance) && maxDistance>=0
    ) {
      materials = materials.filter((item) => {
        if (
          item.latitude === undefined ||
          item.longitude === undefined
        ) {
          return false;
        }

        const distance = calculateDistanceKm(
          userLat,
          userLon,
          item.latitude,
          item.longitude
        );

        return distance !== null && distance <= maxDistance;
      });
    }

    if (String(verificado).toLowerCase() === "true") {
      materials = materials.filter(
        (item) => verified(item.userId)
      );
    }

    materials = materials.filter(item=>item.userId && (item.modoOperacao !== "real" || ALLOW_REAL_COLLECTION));
    const total = materials.length;
    materials = materials.slice((page-1)*limit, page*limit);
    const photos=await Material.find({_id:{$in:materials.map(m=>m._id)}}).select("fotoBase64").lean();
    const photoById=new Map(photos.map(m=>[String(m._id),m.fotoBase64]));

    const responseMaterials = materials.map((item) => {
      const seller = item.userId || {};

      return {
        _id: item._id,
        tipo: item.tipo,
        quantidade: item.quantidade,
        preco: item.preco,
        precoNegociavel: item.precoNegociavel,
        descricao: item.descricao,
        fotoBase64: photoById.get(String(item._id)) || "",

        // GPS público aproximado; endereço preciso combinado no chat.
        latitude: item.latitude == null ? undefined : Number(item.latitude.toFixed(3)),
        longitude: item.longitude == null ? undefined : Number(item.longitude.toFixed(3)),
        modoOperacao:item.modoOperacao || "simulado",
        vendedorTipo:seller.tipoUsuario,

        userId: seller._id,
        userEmail: displayName(seller), // compatibilidade: nome, não e-mail
        vendedorNome:
          seller.nomeEmpresa ||
          seller.nomeCompleto ||
          seller.nomeFantasia ||
          "Usuário",

        vendedorVerificado: verified(seller),
        vendedorEmpresaVerificada: verified(seller) && seller.tipoUsuario !== "pessoa_fisica",
        vendedorKgTotal: Number(seller.kgConfirmado || 0),
        vendedorNota: Number(seller.notaMediaPoc || 0),
        vendedorNegociacoes: Number(seller.negociacoesConfirmadas || 0),
      };
    });

    res.json({
      success: true,
      materials: responseMaterials,
      total,
      page,
      limit,
    });
  })
);

app.post(
  "/marketplace",
  auth,
  asyncRoute(async (req, res) => {
    const {
      tipo,
      quantidade,
      preco,
      precoNegociavel = true,
      descricao,
      fotoBase64,
      latitude,
      longitude, modoOperacao = "simulado",
    } = req.body;

    if (!TIPOS_MATERIAL.includes(tipo)) {
      return res.status(400).json({
        success: false,
        error: "Tipo de material inválido",
      });
    }

    const qtd = parsePositive(quantidade);
    const price = parseNonNegative(preco);

    if (!validQuantity(qtd)) {
      return res.status(400).json({
        success: false,
        error: "Quantidade inválida",
      });
    }

    if (price === null) {
      return res.status(400).json({
        success: false,
        error: "Preço inválido",
      });
    }

    if (qtd > 999999 || price > 99999 || money(price) !== price) {
      return res.status(400).json({
        success: false,
        error: "Valor acima do limite permitido",
      });
    }

    if (String(descricao || "").length > 500) {
      return res.status(400).json({
        success: false,
        error: "Descrição muito longa",
      });
    }

    if (fotoBase64 && (typeof fotoBase64!=="string" || !/^[A-Za-z0-9+/=]+$/.test(fotoBase64) || fotoBase64.length > 7 * 1024 * 1024)) {
      return res.status(400).json({
        success: false,
        error: "Imagem muito grande",
      });
    }

    if (!["real","simulado"].includes(modoOperacao) || (modoOperacao === "real" && !ALLOW_REAL_COLLECTION)) throw httpError(400,"Coleta real não habilitada");
    if (modoOperacao === "real" && !verified(req.user)) throw httpError(403,"Coleta real exige conferência manual do perfil");
    if ((latitude !== undefined || longitude !== undefined) && (latitude == null || longitude == null || !Number.isFinite(Number(latitude)) || !Number.isFinite(Number(longitude)) || Math.abs(Number(latitude))>90 || Math.abs(Number(longitude))>180)) throw httpError(400,"Coordenadas inválidas");
    const material = await Material.create({
      modoOperacao,
      tipo,
      quantidade: qtd,
      quantidadeInicial: qtd,
      preco: price,
      precoNegociavel: Boolean(precoNegociavel),
      descricao: sanitize(descricao),
      fotoBase64: String(fotoBase64 || ""),
      latitude:
        latitude !== undefined && Number.isFinite(Number(latitude))
          ? Number(latitude)
          : undefined,
      longitude:
        longitude !== undefined && Number.isFinite(Number(longitude))
          ? Number(longitude)
          : undefined,
      userId: req.user._id,
    });

    res.status(201).json({
      success: true,
      material,
    });
  })
);

// -----------------------------------------------------------------------------
// Purchase / negotiation
// -----------------------------------------------------------------------------

app.post("/marketplace/buy", auth, asyncRoute(async (req,res)=>{
  const {itemId, quantidade, formaPagamento="dinheiro", precoProposto, coletaMode="comprador", precoColetaProposto, observacaoColeta, chavePedido, precoAnunciado} = req.body;
  if (!isValidObjectId(itemId) || !FORMAS_PAGAMENTO.includes(formaPagamento) || !COLETA_MODES.includes(coletaMode)) throw httpError(400,"Dados de negociação inválidos");
  const qtd=parsePositive(quantidade);
  if (!validQuantity(qtd)) throw httpError(400,"Quantidade inválida (até 3 casas decimais)");
  if (typeof chavePedido!=="string" || !/^[a-zA-Z0-9_-]{12,100}$/.test(chavePedido)) throw httpError(400,"Atualize o aplicativo e tente novamente");
  const oferta=coletaMode==="proposta"?parseNonNegative(precoColetaProposto):null;
  if (coletaMode==="proposta" && (oferta===null || oferta>99999 || money(oferta)!==oferta)) throw httpError(400,"Oferta de coleta inválida (até 2 casas decimais)");
  const obs=sanitize(observacaoColeta);
  if (obs.length>200) throw httpError(400,"Observação de coleta muito longa");
  const pedidoHash=crypto.createHash("sha256").update(JSON.stringify([itemId,qtd,formaPagamento,precoProposto??null,coletaMode,oferta,obs,precoAnunciado??null])).digest("hex");
  const result=await transaction(async session=>{
    const previous=await Negotiation.findOne({compradorId:req.user._id,chavePedido}).session(session);
    if (previous) {
      // Repetição de envio da mesma intenção não cria outra reserva.
      if(previous.pedidoHash!==pedidoHash) throw httpError(409,"Solicitação já utilizada. Consulte Minhas Negociações.");
      return previous;
    }
    const mat=await Material.findById(itemId).session(session);
    if (!mat || !mat.disponivel || qtd>mat.quantidade) throw httpError(409,"Quantidade indisponível");
    if (String(mat.userId)===String(req.user._id)) throw httpError(400,"Você não pode comprar seu próprio anúncio");
    const seller=await User.findById(mat.userId).session(session);
    const buyer=await User.findById(req.user._id).session(session);
    if (!seller || !buyer) throw httpError(404,"Participante não encontrado");
    const mode=mat.modoOperacao || "simulado";
    if (mode==="real" && (!ALLOW_REAL_COLLECTION || !verified(seller) || !verified(buyer))) throw httpError(403,"Coleta real exige habilitação e conferência manual dos dois perfis");
    const proposal=precoProposto===undefined || precoProposto===null ? null : parseNonNegative(precoProposto);
    if (precoProposto!=null && (proposal===null || proposal>99999 || money(proposal)!==proposal || !mat.precoNegociavel)) throw httpError(400,"Proposta de preço inválida ou não permitida");
    if (proposal===null && parseNonNegative(precoAnunciado)!==mat.preco) throw httpError(409,"Preço mudou. Atualize o anúncio e confirme novamente.");
    const price=proposal===null?mat.preco:proposal;
    const total=money(price*qtd);
    mat.quantidade=kg(mat.quantidade-qtd); mat.disponivel=mat.quantidade>0;
    await mat.save({session});
    const [n]=await Negotiation.create([{
      materialId:mat._id,vendedorId:seller._id,compradorId:req.user._id,
      vendedorNome:displayName(seller),compradorNome:displayName(req.user),
      tipo:mat.tipo,quantidade:qtd,precoPorKg:price,valorTotal:total,
      taxaPlataforma:money(total*FEE_RATE),taxaPercentual:FEE_RATE,precoProposto:proposal,
      precoStatus:proposal===null?"aceito":"pendente",formaPagamento,
      versaoFluxo:5,modoOperacao:mode,pagamentoSimulado:true,chavePedido,pedidoHash,
      coletaMode,precoColetaProposto:oferta,observacaoColeta:coletaMode==="proposta"?obs:"",
      statusColeta:coletaMode==="proposta"?"coleta_pendente_aceite":"nao_aplicavel",
      coletaAguardando:coletaMode==="proposta"?"vendedor":null
    }],{session});
    return n;
  });
  res.status(201).json({success:true,negotiation:negotiationView(result),valor:result.valorTotal,taxa:result.taxaPlataforma,message:"Negociação registrada. Nenhum pagamento foi realizado."});
}));

// -----------------------------------------------------------------------------
// Negotiations
// -----------------------------------------------------------------------------

const roleFor = (n,id) => String(n.vendedorId)===String(id)?"vendedor":String(n.compradorId)===String(id)?"comprador":null;
const terminal=n=>["finalizado","cancelado"].includes(n.status);
const pending=n=>n.precoStatus!=="aceito" || !["nao_aplicavel","coleta_aceita"].includes(n.statusColeta);
const confirmed=n=>n.confirmacaoComprador || n.confirmacaoVendedor;
const allowedActions=(n,role)=>{
  if (!role || n.versaoFluxo!==5 || terminal(n)) return [];
  if (n.modoOperacao==="real" && !ALLOW_REAL_COLLECTION) return ["cancelado"].filter(()=>!confirmed(n));
  if (confirmed(n)) return n[role==="comprador"?"confirmacaoComprador":"confirmacaoVendedor"]?[]:["finalizado"];
  const actions=["cancelado"];
  if (pending(n)) return actions;
  if (n.status==="aguardando_pagamento" && role==="vendedor") actions.push("pagamento_aprovado");
  if (["pagamento_aprovado","em_coleta","em_transporte"].includes(n.status)) {
    if (n.status==="pagamento_aprovado") actions.push("em_coleta","em_transporte");
    if (n.status==="em_coleta") actions.push("em_transporte");
    // Etapas de logística são opcionais; não se permite pular o acordo ou confirmação simulada.
    actions.push("finalizado");
  }
  return actions;
};
const negotiationView=(doc, userId)=>{
  const n=typeof doc.toObject==="function"?doc.toObject():{...doc};
  delete n.vendedorEmail; delete n.compradorEmail; delete n.chavePedido; delete n.pedidoHash;
  n.legado=n.versaoFluxo!==5;
  if(n.legado) n.modoOperacao="legado";
  n.acoesStatus=allowedActions(n,roleFor(n,userId));
  return n;
};
const loadNegotiation=async(req,session)=>{
  if(!isValidObjectId(req.params.id)) throw httpError(400,"Negociação inválida");
  const n=await Negotiation.findById(req.params.id).session(session);
  if(!n) throw httpError(404,"Negociação não encontrada");
  const role=roleFor(n,req.user._id);
  if(!role) throw httpError(403,"Você não participa desta negociação");
  if(n.versaoFluxo!==5) throw httpError(409,"Registro anterior à v5, somente leitura. Procure o responsável pela PoC.");
  return {n,role};
};
const restoreStock=async(n,amount,session)=>{
  if(amount<=0) return;
  const mat=await Material.findById(n.materialId).session(session);
  if(!mat) throw httpError(409,"Anúncio original não encontrado; solicite revisão");
  const next=kg(mat.quantidade+amount);
  if(next>mat.quantidadeInicial+0.00001) throw httpError(409,"Estoque inconsistente; solicite revisão");
  mat.quantidade=next;mat.disponivel=next>0;await mat.save({session});
};
app.get("/negociacoes", auth, asyncRoute(async(req,res)=>{
  const items=await Negotiation.find({$or:[{vendedorId:req.user._id},{compradorId:req.user._id}]}).sort({createdAt:-1}).lean();
  res.json({success:true,negociacoes:items.map(n=>negotiationView(n,req.user._id))});
}));
app.put("/negociacoes/:id/status", auth, asyncRoute(async(req,res)=>{
  const {status,pesoColetado}=req.body;
  if(!STATUS_NEGOCIACAO.includes(status)) throw httpError(400,"Status inválido");
  const result=await transaction(async session=>{
    const {n,role}=await loadNegotiation(req,session);
    // Repetição de ações terminais nunca modifica estoque ou métricas.
    if(terminal(n) && n.status===status) return n;
    if(!allowedActions(n,role).includes(status)) throw httpError(409,"Ação não permitida nesta etapa ou perfil");
    if(status==="cancelado"){
      if(!n.estoqueRestaurado){await restoreStock(n,n.quantidade,session);n.estoqueRestaurado=true;}
      n.status=status;
    } else if(status==="finalizado"){
      const weight = n.modoOperacao==="simulado" && pesoColetado===undefined ? (n.pesoColetado ?? n.quantidade) : parsePositive(pesoColetado);
      if(!validQuantity(weight) || weight>n.quantidade) throw httpError(400,"Informe peso positivo, até a quantidade reservada (3 casas decimais)");
      if(n.pesoColetado!==null && n.pesoColetado!==weight) throw httpError(409,"Peso diverge da primeira confirmação. Combine a correção com o responsável pela PoC.");
      n.pesoColetado=weight;
      n[role==="comprador"?"confirmacaoComprador":"confirmacaoVendedor"]=true;
      if(n.confirmacaoComprador && n.confirmacaoVendedor && !n.finalizadoContabilizado){
        if(n.modoOperacao==="real"){
          const users=await User.find({_id:{$in:[n.compradorId,n.vendedorId]}}).session(session);
          if(users.length!==2 || !users.every(verified)) throw httpError(403,"Coleta real exige que ambos permaneçam verificados");
        }
        await restoreStock(n,kg(n.quantidade-weight),session);
        const real=n.modoOperacao==="real";
        const counter=real?"negociacoesConfirmadas":"negociacoesSimuladas";
        const weightCounter=real?"kgConfirmado":"kgSimulado";
        await User.updateOne({_id:n.vendedorId},{$inc:{[counter]:1,[weightCounter]:weight}},{session});
        await User.updateOne({_id:n.compradorId},{$inc:{[counter]:1}},{session});
        n.valorMaterialConfirmado=money(weight*n.precoPorKg);
        n.taxaConfirmadaSimulada=money(n.valorMaterialConfirmado*n.taxaPercentual);
        n.finalizadoContabilizado=true;n.status="finalizado";
      }
    } else { n.status=status; }
    await n.save({session}); return n;
  });
  res.json({success:true,negociacao:negotiationView(result,req.user._id)});
}));
// Antes da segunda confirmação, quem registrou a primeira pode corrigi-la.
app.put("/negociacoes/:id/confirmacao",auth,asyncRoute(async(req,res)=>{
  const result=await transaction(async session=>{
    const {n,role}=await loadNegotiation(req,session);
    const own=role==="comprador"?"confirmacaoComprador":"confirmacaoVendedor";
    const other=role==="comprador"?"confirmacaoVendedor":"confirmacaoComprador";
    if(terminal(n)||!n[own]||n[other])throw httpError(409,"Não há confirmação própria que possa ser retirada");
    n[own]=false;n.pesoColetado=null;await n.save({session});return n;
  });
  res.json({success:true,negociacao:negotiationView(result,req.user._id)});
}));
app.put("/negociacoes/:id/preco", auth, asyncRoute(async(req,res)=>{
  const {acao}=req.body;
  if(!["aceitar","recusar"].includes(acao)) throw httpError(400,"Ação inválida");
  const result=await transaction(async session=>{
    const {n,role}=await loadNegotiation(req,session);
    if(role!=="vendedor" || n.status!=="aguardando_pagamento" || n.precoStatus!=="pendente") throw httpError(409,"Não há proposta de preço pendente para este perfil");
    if(acao==="aceitar") n.precoStatus="aceito";
    else {await restoreStock(n,n.quantidade,session);n.estoqueRestaurado=true;n.status="cancelado";}
    await n.save({session});return n;
  });
  res.json({success:true,negociacao:negotiationView(result,req.user._id)});
}));
app.put("/negociacoes/:id/coleta", auth, asyncRoute(async(req,res)=>{
  const {acao,precoColetaContraproposta,versaoOfertaColeta}=req.body;
  if(!["aceitar","recusar","contrapropor"].includes(acao)) throw httpError(400,"Ação inválida");
  const result=await transaction(async session=>{
    const {n,role}=await loadNegotiation(req,session);
    if(n.status!=="aguardando_pagamento" || n.statusColeta!=="coleta_pendente_aceite" || n.coletaAguardando!==role) throw httpError(409,"Aguardando resposta da outra parte ou proposta encerrada");
    if(versaoOfertaColeta!==n.versaoOfertaColeta) throw httpError(409,"Oferta alterada. Atualize e confira o valor antes de responder.");
    n.versaoOfertaColeta++;
    if(acao==="aceitar"){n.statusColeta="coleta_aceita";n.precoColetaAceito=n.precoColetaProposto;n.coletaAguardando=null;}
    else if(acao==="recusar"){n.statusColeta="coleta_recusada";n.coletaAguardando=null;await restoreStock(n,n.quantidade,session);n.estoqueRestaurado=true;n.status="cancelado";}
    else {
      const value=parseNonNegative(precoColetaContraproposta);
      if(value===null || value>99999 || money(value)!==value) throw httpError(400,"Contraproposta inválida (até 2 casas decimais)");
      n.precoColetaProposto=value;n.coletaAguardando=role==="comprador"?"vendedor":"comprador";
    }
    await n.save({session});return n;
  });
  res.json({success:true,negociacao:negotiationView(result,req.user._id)});
}));

// -----------------------------------------------------------------------------
// Chats
// -----------------------------------------------------------------------------

app.get(
  "/chats",
  auth,
  asyncRoute(async (req, res) => {
    const chats = await Chat.find({
      participants: req.user._id,
    })
      .sort({ lastMessageAt: -1 })
      .populate(
        "participants",
        "_id nomeCompleto nomeEmpresa fotoPerfil tipoUsuario cpf cnpj documentoVerificado documentoVerificadoEm"
      )
      .lean();

    const result = await Promise.all(
      chats.map(async (chat) => {
        chat.participants = chat.participants.map(p=>publicUser(p));
        const other = chat.participants.find(
          (p) => p._id.toString() !== req.user._id.toString()
        );

        const unread = 0; // contador pode ser implementado com readAt por mensagem.

        return {
          _id: chat._id,
          participants: chat.participants,
          lastMessagePreview: chat.lastMessage || "Iniciar conversa...",
          lastMessageAt: chat.lastMessageAt,
          naoLidas: unread,
          otherUser: other || null,
        };
      })
    );

    res.json({
      success: true,
      chats: result,
    });
  })
);

app.post(
  "/chats",
  auth,
  asyncRoute(async (req, res) => {
    const { otherUserId, marketplaceId } = req.body;

    if (!isValidObjectId(otherUserId)) {
      return res.status(400).json({
        success: false,
        error: "Usuário inválido",
      });
    }

    if (req.user._id.toString() === String(otherUserId)) {
      return res.status(400).json({
        success: false,
        error: "Você não pode conversar com você mesmo",
      });
    }

    const other = await User.findById(otherUserId);

    if (!other) {
      return res.status(404).json({
        success: false,
        error: "Usuário não encontrado",
      });
    }

    const participants = [req.user._id, other._id];

    let chat = await Chat.findOne({
      participants: { $all: participants, $size: 2 },
      ...(isValidObjectId(marketplaceId)
        ? { marketplaceId }
        : {}),
    });

    if (!chat) {
      chat = await Chat.create({
        participants,
        marketplaceId:
          isValidObjectId(marketplaceId) ? marketplaceId : null,
      });
    }

    res.json({
      success: true,
      chatId: chat._id,
      chat,
    });
  })
);

app.get(
  "/messages/:chatId",
  auth,
  asyncRoute(async (req, res) => {
    if (!isValidObjectId(req.params.chatId)) {
      return res.status(400).json({
        success: false,
        error: "Chat inválido",
      });
    }

    const chat = await Chat.findOne({
      _id: req.params.chatId,
      participants: req.user._id,
    });

    if (!chat) {
      return res.status(403).json({
        success: false,
        error: "Acesso negado",
      });
    }

    const page = Math.max(1, Math.min(10000,Math.floor(Number(req.query.page)||1)));
    const limit = Math.min(50, Math.max(1, Math.floor(Number(req.query.limit) || 10)));

    const messages = await Message.find({
      chatId: chat._id,
    })
      .sort({ createdAt: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .populate("senderId", "_id nomeCompleto nomeEmpresa")
      .lean();

    res.json({
      success: true,
      messages,
      page,
      limit,
    });
  })
);

app.post(
  "/messages",
  auth,
  asyncRoute(async (req, res) => {
    const { chatId, text } = req.body;

    if (!isValidObjectId(chatId)) {
      return res.status(400).json({
        success: false,
        error: "Chat inválido",
      });
    }

    const cleanText = sanitize(text);

    if (!cleanText) {
      return res.status(400).json({
        success: false,
        error: "Mensagem vazia",
      });
    }

    if (cleanText.length > 1000) {
      return res.status(400).json({
        success: false,
        error: "Mensagem muito longa",
      });
    }

    const chat = await Chat.findOne({
      _id: chatId,
      participants: req.user._id,
    });

    if (!chat) {
      return res.status(403).json({
        success: false,
        error: "Chat não encontrado ou acesso negado",
      });
    }

    const message = await Message.create({
      chatId,
      senderId: req.user._id,
      text: cleanText,
    });

    chat.lastMessage = cleanText;
    chat.lastMessageAt = new Date();
    await chat.save();

    const populated = await Message.findById(message._id)
      .populate("senderId", "_id nomeCompleto nomeEmpresa")
      .lean();

    res.status(201).json({
      success: true,
      message: populated,
    });
  })
);

// -----------------------------------------------------------------------------
// Reviews
// -----------------------------------------------------------------------------

app.post(
  "/avaliacoes",
  auth,
  asyncRoute(async (req, res) => {
    const { negociacaoId, vendedorId, nota, comentario } = req.body;

    if (
      !isValidObjectId(negociacaoId) ||
      !isValidObjectId(vendedorId)
    ) {
      return res.status(400).json({
        success: false,
        error: "Dados da avaliação inválidos",
      });
    }

    const rating = Number(nota);

    if (!Number.isFinite(rating) || rating < 1 || rating > 5) {
      return res.status(400).json({
        success: false,
        error: "Nota deve estar entre 1 e 5",
      });
    }

    const cleanComment = sanitize(comentario);

    if (!cleanComment) {
      return res.status(400).json({
        success: false,
        error: "Comentário obrigatório",
      });
    }

    const review=await transaction(async session=>{
      const n=await Negotiation.findById(negociacaoId).session(session);
      if(!n || n.versaoFluxo!==5 || n.status!=="finalizado") throw httpError(409,"Negociação v5 não finalizada");
      if(String(n.compradorId)!==String(req.user._id) || String(n.vendedorId)!==String(vendedorId)) throw httpError(403,"Você não pode avaliar esta negociação");
      if(n.avaliado) throw httpError(409,"Você já avaliou esta negociação");
      const [r]=await Review.create([{negociacaoId,vendedorId,autorId:req.user._id,nota:rating,comentario:cleanComment,modoOperacao:n.modoOperacao}],{session});
      n.avaliado=true;await n.save({session});
      if(n.modoOperacao==="real"){
        const stats=await Review.aggregate([{$match:{vendedorId:new mongoose.Types.ObjectId(vendedorId),modoOperacao:"real"}},{$group:{_id:null,media:{$avg:"$nota"}}}]).session(session);
        await User.updateOne({_id:vendedorId},{$set:{notaMediaPoc:Number((stats[0]?.media||rating).toFixed(2))}},{session});
      }
      return r;
    });
    res.status(201).json({
      success: true,
      review,
    });
  })
);

app.get(
  "/user/:id/reviews",
  auth,
  asyncRoute(async (req, res) => {
    if (!isValidObjectId(req.params.id)) {
      return res.status(400).json({
        success: false,
        error: "Usuário inválido",
      });
    }

    const reviews = await Review.find({
      vendedorId: req.params.id,
    })
      .sort({ createdAt: -1 })
      .limit(50)
      .populate("autorId", "nomeCompleto nomeEmpresa")
      .lean();

    res.json({
      success: true,
      reviews: reviews.map((review) => ({
        ...review,
        autorEmail: displayName(review.autorId), criadoEm:review.createdAt,
      })),
    });
  })
);

// -----------------------------------------------------------------------------
// Complaints
// -----------------------------------------------------------------------------

app.post(
  "/denuncias",
  auth,
  asyncRoute(async (req, res) => {
    const { tipo, alvoId, motivo, detalhe } = req.body;

    if (!["usuario", "anuncio"].includes(tipo)) {
      return res.status(400).json({
        success: false,
        error: "Tipo de denúncia inválido",
      });
    }

    if (!isValidObjectId(alvoId)) {
      return res.status(400).json({
        success: false,
        error: "Alvo inválido",
      });
    }

    if (!MOTIVOS_DENUNCIA.includes(motivo)) {
      return res.status(400).json({
        success: false,
        error: "Motivo inválido",
      });
    }

    const detail = sanitize(detalhe);

    if (!detail) {
      return res.status(400).json({
        success: false,
        error: "Detalhe obrigatório",
      });
    }

    const complaint = await Complaint.create({
      tipo,
      alvoId,
      autorId: req.user._id,
      motivo,
      detalhe: detail,
    });

    res.status(201).json({
      success: true,
      denuncia: complaint,
    });
  })
);

// -----------------------------------------------------------------------------
// ESG dashboard
// -----------------------------------------------------------------------------

app.get("/esg/dashboard", auth, asyncRoute(async(req,res)=>{
  const groups=await Negotiation.aggregate([
    {$match:{versaoFluxo:5,status:"finalizado",finalizadoContabilizado:true,confirmacaoComprador:true,confirmacaoVendedor:true}},
    {$group:{_id:{modo:"$modoOperacao",tipo:"$tipo"},kg:{$sum:"$pesoColetado"},contagem:{$sum:1},vendedores:{$addToSet:"$vendedorId"},compradores:{$addToSet:"$compradorId"}}}
  ]);
  const aggregate=mode=>{
    const data={totalKg:0,co2Evitado:null,usuariosAtivos:0,negociacoes:0,materiais:{}}, people=new Set();
    for(const g of groups.filter(g=>g._id.modo===mode)){
      data.totalKg+=g.kg;data.negociacoes+=g.contagem;data.materiais[g._id.tipo]=kg(g.kg);
      for(const id of [...g.vendedores,...g.compradores])people.add(String(id));
    }
    data.totalKg=kg(data.totalKg);data.usuariosAtivos=people.size;return data;
  };
  res.json({success:true,dados:aggregate("real"),simulados:aggregate("simulado"),aviso:"Pesagem declarada e confirmada pelas partes; não é comprovação independente de reciclagem ou CO₂."});
}));

// -----------------------------------------------------------------------------
// Error handling
// -----------------------------------------------------------------------------

app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: "Rota não encontrada",
    path: req.originalUrl,
  });
});

app.use((err, req, res, next) => {
  if (err.status && err.status>=400 && err.status<500) return res.status(err.status).json({success:false,error:err.type ? "Requisição inválida ou muito grande." : err.message});
  // Não registrar payloads ou documentos pessoais.
  console.error("API Error:", err.name, err.code || "");

  if (err?.code === 11000) {
    return res.status(409).json({
      success: false,
      error: "Registro duplicado",
    });
  }

  if (err instanceof mongoose.Error.ValidationError) {
    return res.status(400).json({
      success: false,
      error: "Dados inválidos. Confira os campos.",
    });
  }

  res.status(500).json({
    success: false,
    error: "Erro interno do servidor",
  });
});

// -----------------------------------------------------------------------------
// Database + server
// -----------------------------------------------------------------------------

async function start() {
  try {
    if (!MONGODB_URI) {
      throw new Error(
        "Configure MONGODB_URI (ou MONGO_URI) no arquivo .env"
      );
    }

    await mongoose.connect(MONGODB_URI);
    // As transações exigem Atlas/replica set ou cluster fragmentado.
    await Promise.all([User.init(),Material.init(),Negotiation.init(),Chat.init(),Message.init(),Review.init(),Complaint.init()]);
    await User.createIndexes(); await Negotiation.createIndexes();
    const hello=await mongoose.connection.db.admin().command({hello:1});
    if(!hello.setName && hello.msg!=="isdbgrid") throw new Error("MongoDB precisa de replica set/Atlas para as transações da PoC.");

    console.log("✅ MongoDB conectado");

    app.listen(PORT, "0.0.0.0", () => {
      console.log(`🚀 ReciTech API rodando na porta ${PORT}`);
      console.log(`🌐 http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error("Falha ao iniciar API:", error.name, error.code || "", error.message?.includes("MongoDB precisa") ? error.message : "Verifique as variáveis, conexão e índices.");
    process.exit(1);
  }
}

if (require.main === module) start();

module.exports = app;
