import os
import secrets
from datetime import datetime, timedelta
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    get_jwt_identity,
    jwt_required,
)
from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    cast,
    func,
    select,
)
from werkzeug.utils import secure_filename

from database import (
    Base,
    engine,
    db_session,
    Funcionario,
    Equipe,
    MembroEquipe,
    Produto,
    Producao,
    Material,
    Turno,
    MaterialProduto,
    Job,
)

# Modelos auxiliares: não exigem alteração do database.py.
try:
    from database import JobImagem, ProdutoEquipe
except ImportError:
    from sqlalchemy import Column

    class ProdutoEquipe(Base):
        __tablename__ = "produto_equipe"

        __table_args__ = (
            UniqueConstraint(
                "fk_id_produto",
                name="uq_produto_equipe_produto",
            ),
        )

        id_produto_equipe = Column(
            Integer,
            primary_key=True,
            autoincrement=True,
        )

        fk_id_produto = Column(
            Integer,
            ForeignKey("produto.id_produto"),
            nullable=False,
        )

        fk_id_equipe = Column(
            Integer,
            ForeignKey("equipe.id_equipe"),
            nullable=False,
        )

    class JobImagem(Base):
        __tablename__ = "job_imagem"

        id_imagem = Column(
            Integer,
            primary_key=True,
            autoincrement=True,
        )

        fk_id_job = Column(
            Integer,
            ForeignKey("job.id_job"),
            nullable=False,
        )

        nome_arquivo = Column(String(255), nullable=False)
        nome_original = Column(String(255), nullable=False)

        data_upload = Column(
            DateTime,
            nullable=False,
            default=datetime.now,
        )


# Cria somente as tabelas que ainda não existem.
Base.metadata.create_all(bind=engine)

load_dotenv()

app = Flask(__name__)

app.config["SECRET_KEY"] = os.getenv(
    "SECRET_KEY",
    "Grafica_EPA",
)

app.config["JWT_SECRET_KEY"] = os.getenv(
    "JWT_SECRET_KEY",
    app.config["SECRET_KEY"],
)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

jwt = JWTManager(app)

UPLOAD_FOLDER = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "uploads",
)

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

EXTENSOES_DOCUMENTOS = {
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
}

EXTENSOES_IMAGENS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
}


# =========================================================
# FUNÇÕES AUXILIARES
# =========================================================

@app.teardown_appcontext
def shutdown_session(_exception=None):
    db_session.remove()


def usuario_atual():
    try:
        return db_session.get(
            Funcionario,
            int(get_jwt_identity()),
        )
    except (TypeError, ValueError):
        return None


def usuario_e_admin():
    usuario = usuario_atual()

    return bool(
        usuario
        and str(usuario.perfil).lower() == "admin"
    )


def admin_required(funcao):
    @wraps(funcao)
    def wrapper(*args, **kwargs):

        if not usuario_e_admin():
            return jsonify({
                "msg": (
                    "Acesso negado: somente administradores "
                    "podem acessar."
                )
            }), 403

        return funcao(*args, **kwargs)

    return wrapper


def equipes_do_usuario(id_funcionario):

    ids = {
        linha[0]
        for linha in (
            db_session.query(MembroEquipe.fk_id_equipe)
            .filter(
                MembroEquipe.fk_id_func == id_funcionario
            )
            .all()
        )
    }

    ids.update(
        linha[0]
        for linha in (
            db_session.query(Equipe.id_equipe)
            .filter(
                Equipe.fk_id_func == id_funcionario
            )
            .all()
        )
    )

    return sorted(ids)


def resposta_erro(mensagem, status=400):
    return jsonify({"erro": mensagem}), status


def pagina_valida(valor):
    return max(1, valor or 1)


def serializar_imagem(imagem):
    return {
        "id_imagem": imagem.id_imagem,
        "nome_original": imagem.nome_original,
        "data_upload": (
            imagem.data_upload.strftime("%d/%m/%Y %H:%M")
            if imagem.data_upload else None
        ),
    }


# =========================================================
# STATUS DA API
# =========================================================

@app.route("/", methods=["GET"])
def index():

    return jsonify({
        "msg": "API Gráfica EPA ativa",
        "atualizado_em": datetime.now().isoformat(
            timespec="seconds"
        ),
    }), 200


# =========================================================
# LOGIN E USUÁRIOS
# =========================================================

@app.route("/login", methods=["POST"])
def login():

    try:
        dados = request.get_json(silent=True)

        if not isinstance(dados, dict):
            return resposta_erro(
                "Envie os dados em formato JSON."
            )

        email = (dados.get("email") or "").strip()
        senha = dados.get("senha") or ""

        if not email or not senha:
            return resposta_erro(
                "Informe e-mail e senha."
            )

        usuario = db_session.execute(
            select(Funcionario).where(
                Funcionario.email == email
            )
        ).scalar_one_or_none()

        if (
            not usuario
            or not usuario.check_password_hash(senha)
        ):
            return resposta_erro(
                "E-mail ou senha inválidos.",
                401,
            )

        token = create_access_token(
            identity=str(usuario.id_funcinario),

            additional_claims={
                "id_funcinario": str(
                    usuario.id_funcinario
                ),
                "nome": usuario.nome,
                "perfil": usuario.perfil,
            },

            expires_delta=timedelta(minutes=30),
        )

        return jsonify({
            "access_token": token
        }), 200

    except Exception:
        app.logger.exception(
            "Erro ao realizar login."
        )

        return resposta_erro(
            "Erro interno ao realizar login.",
            500,
        )




@app.route("/usuarios/existe-admin", methods=["GET"])
def verificar_existe_admin():
    existe = (
        db_session.execute(
            select(Funcionario).where(Funcionario.perfil == "admin")
        ).first()
        is not None
    )
    return jsonify({"existe_admin": existe}), 200


@app.route("/usuarios", methods=["POST"])
@jwt_required(optional=True)
def cadastro():

    existe_admin = (
        db_session.execute(
            select(Funcionario).where(Funcionario.perfil == "admin")
        ).first()
        is not None
    )

    # Se já existe um admin, bloqueia qualquer cadastro que não seja feito por um admin logado
    if existe_admin and not usuario_e_admin():
        return resposta_erro(
            "Acesso negado: somente administradores podem cadastrar novos usuários.",
            403,
        )

    dados = request.get_json(silent=True)

    if not isinstance(dados, dict):
        return resposta_erro(
            "Envie os dados em formato JSON."
        )

    nome = (dados.get("nome") or "").strip()
    email = (dados.get("email") or "").strip()

    cpf = "".join(
        caractere
        for caractere in str(dados.get("cpf") or "")
        if caractere.isdigit()
    )

    senha = dados.get("senha") or ""

    if (
        not nome
        or not email
        or not senha
        or len(cpf) != 11
    ):
        return resposta_erro(
            "Informe nome, e-mail, senha e CPF válido "
            "com 11 números."
        )

    # Define o papel: 1º usuário é obrigatoriamente 'admin'; nos demais, o admin escolhe
    if not existe_admin:
        perfil_final = "admin"
    else:
        perfil_solicitado = (dados.get("perfil") or "funcionario").strip().lower()
        perfil_final = perfil_solicitado if perfil_solicitado in ("admin", "funcionario") else "funcionario"

    try:
        existente = db_session.execute(
            select(Funcionario).where(
                (Funcionario.email == email)
                | (Funcionario.cpf == cpf)
            )
        ).scalar_one_or_none()

        if existente:
            return resposta_erro(
                "Já existe um usuário com esse e-mail ou CPF.",
                409,
            )

        novo_usuario = Funcionario(
            nome=nome,
            email=email,
            cpf=cpf,
            perfil=perfil_final,
        )

        novo_usuario.set_senha_hash(senha)

        db_session.add(novo_usuario)
        db_session.commit()

        return jsonify({
            "msg": "Usuário criado com sucesso.",
            "user_id": novo_usuario.id_funcinario,
            "perfil": novo_usuario.perfil,
        }), 201

    except Exception:
        db_session.rollback()

        app.logger.exception(
            "Erro ao cadastrar usuário."
        )

        return resposta_erro(
            "Erro interno ao registrar usuário.",
            500,
        )


@app.route("/usuarios/<int:id_usuario>/perfil", methods=["PUT"])
@jwt_required()
@admin_required
def alterar_perfil_usuario(id_usuario):

    dados = request.get_json(silent=True)

    if not isinstance(dados, dict):
        return resposta_erro("Envie os dados em JSON.")

    novo_perfil = (dados.get("perfil") or "").strip().lower()

    if novo_perfil not in ("admin", "funcionario"):
        return resposta_erro("Papel inválido. Use 'admin' ou 'funcionario'.")

    if int(get_jwt_identity()) == id_usuario and novo_perfil != "admin":
        return resposta_erro("Você não pode remover seu próprio papel de administrador.", 400)

    try:
        usuario = db_session.get(Funcionario, id_usuario)

        if not usuario:
            return resposta_erro("Usuário não encontrado.", 404)

        usuario.perfil = novo_perfil
        db_session.commit()

        return jsonify({
            "mensagem": f"Papel de {usuario.nome} atualizado para {novo_perfil}."
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao alterar papel do usuário.")
        return resposta_erro("Erro interno ao alterar papel.", 500)


@app.route("/usuarios", methods=["GET"])
@jwt_required()
@admin_required
def listar_usuarios():

    try:
        usuarios = db_session.execute(
            select(Funcionario).order_by(
                Funcionario.id_funcinario.asc()
            )
        ).scalars().all()

        return jsonify([
            usuario.serialize()
            for usuario in usuarios
        ]), 200

    except Exception:
        app.logger.exception(
            "Erro ao listar usuários."
        )

        return resposta_erro(
            "Erro ao listar usuários.",
            500,
        )


@app.route(
    "/usuarios/<int:id_usuario>",
    methods=["PUT"],
)
@jwt_required()
def atualizar_usuario(id_usuario):

    if str(get_jwt_identity()).strip() != str(id_usuario):
        return resposta_erro(
            "Você só pode atualizar o próprio perfil.",
            403,
        )

    dados = request.get_json(silent=True)

    if not isinstance(dados, dict):
        return resposta_erro("JSON inválido.")

    try:
        usuario = db_session.get(
            Funcionario,
            id_usuario,
        )

        if usuario is None:
            return resposta_erro(
                "Usuário não encontrado.",
                404,
            )

        if "nome" in dados:
            nome_novo = str(
                dados.get("nome") or ""
            ).strip()

            if nome_novo:
                usuario.nome = nome_novo

        if "senha" in dados:
            senha_nova = str(
                dados.get("senha") or ""
            )

            if len(senha_nova) < 8:
                return resposta_erro(
                    "A senha deve ter pelo menos 8 caracteres."
                )

            usuario.set_senha_hash(senha_nova)

        if "email" in dados:
            email_novo = str(
                dados.get("email") or ""
            ).strip()

            if email_novo and email_novo != usuario.email:

                existente = db_session.execute(
                    select(Funcionario).where(
                        Funcionario.email == email_novo
                    )
                ).scalar_one_or_none()

                if existente:
                    return resposta_erro(
                        "O e-mail já está em uso.",
                        409,
                    )

                usuario.email = email_novo

        # Esta rota nunca altera o perfil do usuário.
        db_session.commit()

        return jsonify({
            "msg": "Usuário atualizado com sucesso."
        }), 200

    except Exception:
        db_session.rollback()

        app.logger.exception(
            "Erro ao atualizar usuário."
        )

        return resposta_erro(
            "Erro interno ao atualizar usuário.",
            500,
        )


@app.route(
    "/usuarios/<int:id_usuario>",
    methods=["GET"],
)
@jwt_required()
def obter_detalhes_usuario(id_usuario):

    if str(get_jwt_identity()).strip() != str(id_usuario):
        return resposta_erro(
            "Você só pode visualizar o próprio perfil.",
            403,
        )

    try:
        usuario = db_session.get(
            Funcionario,
            id_usuario,
        )

        if usuario is None:
            return resposta_erro(
                "Usuário não encontrado.",
                404,
            )

        return jsonify({
            "id_funcinario": usuario.id_funcinario,
            "nome": usuario.nome,
            "email": usuario.email,
            "cpf": usuario.cpf,
            "perfil": usuario.perfil,

            "data_cadastro": (
                usuario.data_cadastro.strftime(
                    "%d/%m/%Y %H:%M:%S"
                )
                if usuario.data_cadastro else None
            ),
        }), 200

    except Exception:
        app.logger.exception(
            "Erro ao obter detalhes do usuário."
        )

        return resposta_erro(
            "Erro interno ao buscar usuário.",
            500,
        )


# =========================================================
# EQUIPES E MEMBROS
# SOMENTE ADMINISTRADORES
# =========================================================

@app.route(
    "/equipe",
    methods=["GET", "POST"],
)
@jwt_required()
@admin_required
def api_equipe():

    if request.method == "POST":

        dados = request.get_json(silent=True)

        if not isinstance(dados, dict):
            return resposta_erro(
                "JSON inválido ou malformado."
            )

        cpf = "".join(
            caractere
            for caractere in str(
                dados.get("cpf") or ""
            )
            if caractere.isdigit()
        )

        nome_equipe = (
            dados.get("nome_equipe") or ""
        ).strip()

        if len(cpf) != 11 or not nome_equipe:
            return resposta_erro(
                "Informe um CPF válido e o nome da equipe."
            )

        try:
            funcionario = db_session.query(
                Funcionario
            ).filter(
                Funcionario.cpf == cpf
            ).first()

            if not funcionario:
                return resposta_erro(
                    "Funcionário responsável não localizado.",
                    404,
                )

            nova_equipe = Equipe(
                nome_equipe=nome_equipe,
                fk_id_func=funcionario.id_funcinario,
            )

            db_session.add(nova_equipe)
            db_session.commit()

            return jsonify({
                "mensagem": "Equipe cadastrada com sucesso!",
                "id_equipe": nova_equipe.id_equipe,
                "equipe": nome_equipe,
                "responsavel": funcionario.nome,
            }), 201

        except Exception:
            db_session.rollback()

            app.logger.exception(
                "Erro ao cadastrar equipe."
            )

            return resposta_erro(
                "Erro interno ao cadastrar equipe.",
                500,
            )

    pagina = pagina_valida(
        request.args.get("page", 1, type=int)
    )

    por_pagina = 3

    try:
        total = db_session.query(Equipe).count()

        total_paginas = max(
            1,
            (total + por_pagina - 1) // por_pagina,
        )

        pagina = min(pagina, total_paginas)

        resultado = (
            db_session.query(Equipe)
            .order_by(Equipe.id_equipe.desc())
            .offset((pagina - 1) * por_pagina)
            .limit(por_pagina)
            .all()
        )

        lista = [{
            "id_equipe": equipe.id_equipe,
            "fk_id_func": equipe.fk_id_func,
            "nome_equipe": equipe.nome_equipe,
        } for equipe in resultado]

        return jsonify({
            "lista_equipe": lista,
            "current_page": pagina,
            "total_pages": total_paginas,
            "total_equipe": total,
        }), 200

    except Exception:
        app.logger.exception(
            "Erro ao listar equipes."
        )

        return resposta_erro(
            "Erro interno ao listar equipes.",
            500,
        )


@app.route(
    "/api/equipe/<int:id_equipe>",
    methods=["GET"],
)
@jwt_required()
@admin_required
def obter_equipe(id_equipe):

    try:
        equipe = db_session.get(
            Equipe,
            id_equipe,
        )

        if not equipe:
            return resposta_erro(
                "Equipe não encontrada.",
                404,
            )

        membros = (
            db_session.query(Funcionario)
            .join(
                MembroEquipe,
                MembroEquipe.fk_id_func
                == Funcionario.id_funcinario,
            )
            .filter(
                MembroEquipe.fk_id_equipe == id_equipe
            )
            .all()
        )

        responsavel = (
            db_session.get(
                Funcionario,
                equipe.fk_id_func,
            )
            if equipe.fk_id_func else None
        )

        ids_membros = {
            membro.id_funcinario
            for membro in membros
        }

        if (
            responsavel
            and responsavel.id_funcinario not in ids_membros
        ):
            membros.append(responsavel)

        return jsonify({
            "id_equipe": equipe.id_equipe,
            "nome_equipe": equipe.nome_equipe,
            "id_criador_responsavel": equipe.fk_id_func,

            "membros": [{
                "id_funcionario": membro.id_funcinario,
                "nome": membro.nome,
                "email": membro.email,
                "cpf": membro.cpf,
            } for membro in membros],
        }), 200

    except Exception:
        app.logger.exception(
            "Erro ao buscar equipe %s.",
            id_equipe,
        )

        return resposta_erro(
            "Erro interno ao buscar equipe.",
            500,
        )


@app.route(
    "/equipe/<int:id_equipe>/membros",
    methods=["POST", "PUT"],
)
@jwt_required()
@admin_required
def api_gerenciar_membros(id_equipe):

    try:
        equipe = db_session.get(
            Equipe,
            id_equipe,
        )

        if not equipe:
            return resposta_erro(
                "Equipe não encontrada.",
                404,
            )

        dados = request.get_json(silent=True)

        if not isinstance(dados, dict):
            return resposta_erro("JSON inválido.")

        if request.method == "POST":

            cpf = "".join(
                caractere
                for caractere in str(
                    dados.get("cpf") or ""
                )
                if caractere.isdigit()
            )

            funcionario = db_session.query(
                Funcionario
            ).filter(
                Funcionario.cpf == cpf
            ).first()

            if not funcionario:
                return resposta_erro(
                    "Funcionário não localizado.",
                    404,
                )

            total = db_session.query(
                MembroEquipe
            ).filter(
                MembroEquipe.fk_id_equipe == id_equipe
            ).count()

            ja_membro = db_session.query(
                MembroEquipe
            ).filter(
                MembroEquipe.fk_id_equipe == id_equipe,
                MembroEquipe.fk_id_func
                == funcionario.id_funcinario,
            ).first()

            if ja_membro:
                return resposta_erro(
                    "Este funcionário já é membro da equipe.",
                    400,
                )

            if total >= 5:
                return resposta_erro(
                    "Esta equipe já possui 5 membros.",
                    400,
                )

            db_session.add(
                MembroEquipe(
                    fk_id_equipe=id_equipe,
                    fk_id_func=funcionario.id_funcinario,
                )
            )

            db_session.commit()

            return jsonify({
                "mensagem": (
                    f"{funcionario.nome} adicionado "
                    "à equipe com sucesso!"
                )
            }), 201

        cpf_antigo = "".join(
            caractere
            for caractere in str(
                dados.get("cpf_antigo") or ""
            )
            if caractere.isdigit()
        )

        cpf_novo = "".join(
            caractere
            for caractere in str(
                dados.get("cpf_novo") or ""
            )
            if caractere.isdigit()
        )

        funcionario_antigo = db_session.query(
            Funcionario
        ).filter(
            Funcionario.cpf == cpf_antigo
        ).first()

        funcionario_novo = db_session.query(
            Funcionario
        ).filter(
            Funcionario.cpf == cpf_novo
        ).first()

        if not funcionario_antigo or not funcionario_novo:
            return resposta_erro(
                "Um ou ambos os funcionários não foram localizados.",
                404,
            )

        vaga = db_session.query(
            MembroEquipe
        ).filter(
            MembroEquipe.fk_id_equipe == id_equipe,
            MembroEquipe.fk_id_func
            == funcionario_antigo.id_funcinario,
        ).first()

        if not vaga:
            return resposta_erro(
                "O funcionário antigo não faz parte desta equipe.",
                404,
            )

        ja_membro = db_session.query(
            MembroEquipe
        ).filter(
            MembroEquipe.fk_id_equipe == id_equipe,
            MembroEquipe.fk_id_func
            == funcionario_novo.id_funcinario,
        ).first()

        if ja_membro:
            return resposta_erro(
                "O novo funcionário já é membro da equipe.",
                400,
            )

        vaga.fk_id_func = funcionario_novo.id_funcinario

        db_session.commit()

        return jsonify({
            "mensagem": "Substituição realizada com sucesso!",
            "saiu": funcionario_antigo.nome,
            "entrou": funcionario_novo.nome,
        }), 200

    except Exception:
        db_session.rollback()

        app.logger.exception(
            "Erro ao gerenciar membros da equipe."
        )

        return resposta_erro(
            "Erro interno ao gerenciar membros.",
            500,
        )


@app.route(
    "/equipe/<int:id_equipe>/membros/<int:id_funcionario>",
    methods=["DELETE"],
)
@jwt_required()
@admin_required
def api_remover_membro(
    id_equipe,
    id_funcionario,
):

    try:
        membro = db_session.query(
            MembroEquipe
        ).filter(
            MembroEquipe.fk_id_equipe == id_equipe,
            MembroEquipe.fk_id_func == id_funcionario,
        ).first()

        if not membro:
            return resposta_erro(
                "Este funcionário não faz parte da equipe.",
                404,
            )

        db_session.delete(membro)
        db_session.commit()

        return jsonify({
            "mensagem": "Membro removido da equipe com sucesso!"
        }), 200

    except Exception:
        db_session.rollback()

        app.logger.exception(
            "Erro ao remover membro da equipe."
        )

        return resposta_erro(
            "Erro interno ao remover membro.",
            500,
        )


@app.route("/equipe/minhas", methods=["GET"])
@jwt_required()
def api_minhas_equipes():

    try:
        id_funcionario = int(get_jwt_identity())

        ids = equipes_do_usuario(id_funcionario)

        equipes = (
            db_session.query(Equipe)
            .filter(
                Equipe.id_equipe.in_(ids or [-1])
            )
            .order_by(Equipe.nome_equipe.asc())
            .all()
        )

        return jsonify({
            "equipes": [{
                "id_equipe": equipe.id_equipe,
                "nome_equipe": equipe.nome_equipe,
            } for equipe in equipes]
        }), 200

    except Exception:
        app.logger.exception(
            "Erro ao listar equipes do funcionário."
        )

        return resposta_erro(
            "Erro ao consultar suas equipes.",
            500,
        )


def _salvar_imagens_producao(id_producao, arquivos):
    validos = []
    for arquivo in arquivos:
        if not arquivo or not arquivo.filename:
            continue
        nome_original = os.path.basename(arquivo.filename.replace("\\", "/"))
        nome_seguro = secure_filename(nome_original)
        extensao = os.path.splitext(nome_seguro)[1].lower()
        if extensao not in EXTENSOES_IMAGENS:
            raise ValueError("Use somente imagens PNG, JPG, JPEG ou WEBP.")
        validos.append((arquivo, nome_seguro))

    if not validos:
        return

    pasta = os.path.join(UPLOAD_FOLDER, "producao", str(id_producao))
    os.makedirs(pasta, exist_ok=True)

    for arquivo, nome_seguro in validos:
        nome_final = (
            f"{datetime.now().strftime('%Y%m%d%H%M%S%f')}_"
            f"{secrets.token_hex(3)}_{nome_seguro}"
        )
        arquivo.save(os.path.join(pasta, nome_final))


@app.route("/producao/<int:id_producao>/imagens", methods=["POST"])
@jwt_required()
def enviar_imagens_producao_api(id_producao):
    if usuario_e_admin():
        return resposta_erro("Administradores não podem enviar imagens.", 403)

    producao = db_session.get(Producao, id_producao)
    if not producao:
        return resposta_erro("Produção não encontrada.", 404)

    arquivos = request.files.getlist("imagens")
    if not any(a and a.filename for a in arquivos):
        return resposta_erro("Selecione pelo menos uma imagem.")

    try:
        _salvar_imagens_producao(id_producao, arquivos)
        return jsonify({"mensagem": "Imagens da produção salvas com sucesso!"}), 201
    except ValueError as err:
        return resposta_erro(str(err))
    except Exception:
        app.logger.exception("Erro ao salvar imagens da produção.")
        return resposta_erro("Erro interno ao salvar imagens.", 500)


@app.route("/producao/<int:id_producao>/imagens/<path:nome_arquivo>", methods=["GET"])
@jwt_required()
def obter_imagem_producao_api(id_producao, nome_arquivo):
    pasta = os.path.join(UPLOAD_FOLDER, "producao", str(id_producao))
    nome_seguro = os.path.basename(nome_arquivo)
    caminho = os.path.join(pasta, nome_seguro)

    if not os.path.isfile(caminho):
        return resposta_erro("Imagem não encontrada.", 404)

    return send_from_directory(
        pasta,
        nome_seguro,
        as_attachment=(request.args.get("download") == "1"),
    )


# =========================================================
# JOBS E IMAGENS
# =========================================================

@app.route(
    "/jobs",
    methods=["GET", "POST"],
)
@jwt_required()
def api_jobs_json():

    if request.method == "POST":

        if not usuario_e_admin():
            return resposta_erro(
                "Somente administradores podem cadastrar Jobs.",
                403,
            )

        dados = request.get_json(silent=True)

        if not isinstance(dados, dict):
            return resposta_erro(
                "Envie os dados do Job em JSON."
            )

        descricao = (
            dados.get("descricao") or ""
        ).strip()

        formato = (
            dados.get("formato") or "Padrão"
        ).strip() or "Padrão"

        if not descricao:
            return resposta_erro(
                "A descrição do Job é obrigatória."
            )

        try:
            job = Job(
                descricao=descricao,
                formato=formato,
                status="Aguardando Produção",
            )

            db_session.add(job)
            db_session.commit()

            return jsonify({
                "mensagem": "Job cadastrado com sucesso!",
                "id_job": job.id_job,
            }), 201

        except Exception:
            db_session.rollback()

            app.logger.exception(
                "Erro ao cadastrar Job."
            )

            return resposta_erro(
                "Erro ao cadastrar Job.",
                500,
            )

    pagina = pagina_valida(
        request.args.get("page", 1, type=int)
    )

    por_pagina = 5

    consulta = db_session.query(Job)

    # Funcionários recebem apenas Jobs disponíveis.
    if not usuario_e_admin():
        consulta = consulta.filter(
            Job.status == "Aguardando Produção"
        )

    total = consulta.count()

    total_paginas = max(
        1,
        (total + por_pagina - 1) // por_pagina,
    )

    pagina = min(pagina, total_paginas)

    jobs = (
        consulta.order_by(Job.id_job.desc())
        .offset((pagina - 1) * por_pagina)
        .limit(por_pagina)
        .all()
    )

    lista = []

    for job in jobs:

        imagens = (
            db_session.query(JobImagem)
            .filter(
                JobImagem.fk_id_job == job.id_job
            )
            .order_by(JobImagem.id_imagem.desc())
            .all()
        )

        lista.append({
            "id_job": job.id_job,
            "descricao": job.descricao,
            "formato": job.formato,
            "status": job.status,

            "data_criacao": (
                job.data_criacao.strftime(
                    "%d/%m/%Y %H:%M"
                )
                if job.data_criacao else None
            ),

            "imagens": [
                serializar_imagem(imagem)
                for imagem in imagens
            ],
        })

    return jsonify({
        "jobs": lista,
        "current_page": pagina,
        "total_pages": total_paginas,
        "total_items": total,
    }), 200


@app.route(
    "/jobs/<int:id_job>/imagens",
    methods=["POST"],
)
@jwt_required()
@admin_required
def enviar_imagens_job(id_job):

    job = db_session.get(Job, id_job)

    if not job:
        return resposta_erro(
            "Job não encontrado.",
            404,
        )

    arquivos = request.files.getlist("imagens")
    validos = []

    for arquivo in arquivos:

        if not arquivo or not arquivo.filename:
            continue

        nome_original = os.path.basename(
            arquivo.filename.replace("\\", "/")
        )

        nome_seguro = secure_filename(nome_original)

        extensao = os.path.splitext(
            nome_seguro
        )[1].lower()

        if extensao not in EXTENSOES_IMAGENS:
            return resposta_erro(
                "Use somente imagens PNG, JPG, JPEG ou WEBP."
            )

        validos.append((
            arquivo,
            nome_original,
            nome_seguro,
        ))

    if not validos:
        return resposta_erro(
            "Selecione pelo menos uma imagem."
        )

    pasta = os.path.join(
        UPLOAD_FOLDER,
        "jobs",
        str(id_job),
    )

    os.makedirs(pasta, exist_ok=True)

    caminhos_salvos = []

    try:
        for arquivo, nome_original, nome_seguro in validos:

            nome_final = (
                f"{datetime.now().strftime('%Y%m%d%H%M%S%f')}_"
                f"{secrets.token_hex(3)}_{nome_seguro}"
            )

            caminho = os.path.join(
                pasta,
                nome_final,
            )

            arquivo.save(caminho)
            caminhos_salvos.append(caminho)

            db_session.add(
                JobImagem(
                    fk_id_job=id_job,
                    nome_arquivo=nome_final,
                    nome_original=nome_original,
                )
            )

        db_session.commit()

        return jsonify({
            "mensagem": "Imagens enviadas com sucesso."
        }), 201

    except Exception:
        db_session.rollback()

        for caminho in caminhos_salvos:
            try:
                os.remove(caminho)
            except OSError:
                pass

        app.logger.exception(
            "Erro ao enviar imagens do Job."
        )

        return resposta_erro(
            "Erro ao enviar imagens.",
            500,
        )

@app.route(
    "/jobs/<int:id_job>/imagens/<int:id_imagem>",
    methods=["GET"],
)
@jwt_required()
def obter_imagem_job(id_job, id_imagem):

    imagem = db_session.query(
        JobImagem
    ).filter(
        JobImagem.id_imagem == id_imagem,
        JobImagem.fk_id_job == id_job,
    ).first()

    if not imagem:
        return resposta_erro(
            "Imagem não encontrada.",
            404,
        )

    if not usuario_e_admin():

        job = db_session.get(Job, id_job)

        if not job or job.status != "Aguardando Produção":

            id_produto = request.args.get(
                "id_produto",
                type=int,
            )

            ids_equipes = equipes_do_usuario(
                int(get_jwt_identity())
            )

            produto = (
                db_session.query(Produto)
                .join(
                    ProdutoEquipe,
                    ProdutoEquipe.fk_id_produto
                    == Produto.id_produto,
                )
                .filter(
                    Produto.id_produto == id_produto,
                    Produto.fk_id_job == id_job,
                    ProdutoEquipe.fk_id_equipe.in_(
                        ids_equipes or [-1]
                    ),
                )
                .first()
            )

            if not produto:
                return resposta_erro(
                    "Você não tem acesso a esta imagem.",
                    403,
                )

    pasta = os.path.join(
        UPLOAD_FOLDER,
        "jobs",
        str(id_job),
    )

    return send_from_directory(
        pasta,
        imagem.nome_arquivo,
        as_attachment=(
            request.args.get("download") == "1"
        ),
        download_name=imagem.nome_original,
    )



@app.route(
    "/job/<int:id_job>/status",
    methods=["PUT"],
)
@jwt_required()
@admin_required
def atualizar_status_job(id_job):

    dados = request.get_json(silent=True)

    if not isinstance(dados, dict):
        return resposta_erro(
            "Envie o status em formato JSON."
        )

    status = dados.get("status")

    permitidos = {
        "Aguardando Produção",
        "Em Produção",
        "Concluído",
    }

    if status not in permitidos:
        return resposta_erro("Status inválido.")

    try:
        job = db_session.get(Job, id_job)

        if not job:
            return resposta_erro(
                "Job não encontrado.",
                404,
            )

        job.status = status
        db_session.commit()

        return jsonify({
            "mensagem": "Status atualizado com sucesso."
        }), 200

    except Exception:
        db_session.rollback()

        app.logger.exception(
            "Erro ao atualizar status do Job."
        )

        return resposta_erro(
            "Erro ao atualizar status.",
            500,
        )


# =========================================================
# PRODUTOS
# FUNCIONÁRIO CADASTRA / ADMINISTRADOR CONSULTA
# =========================================================

@app.route(
    "/produto",
    methods=["GET", "POST"],
)
@jwt_required()
def api_produto():

    if request.method == "POST":

        if usuario_e_admin():
            return resposta_erro(
                "Administradores não podem cadastrar produtos.",
                403,
            )

        dados = request.get_json(silent=True)

        if not isinstance(dados, dict):
            return resposta_erro(
                "Envie os dados do produto em JSON."
            )

        descricao = (
            dados.get("descricao") or ""
        ).strip()

        quantidade = dados.get(
            "quantidade_planejada"
        )

        formato = (
            dados.get("formato") or "Padrão"
        ).strip() or "Padrão"

        job_id = dados.get("job_id")
        equipe_id = dados.get("fk_id_equipe")
        material_id = dados.get("material_id")

        if not all((
            descricao,
            quantidade,
            job_id,
            equipe_id,
        )):
            return resposta_erro(
                "Preencha Job, equipe, descrição e quantidade."
            )

        try:
            id_funcionario = int(
                get_jwt_identity()
            )

            job = db_session.get(
                Job,
                int(job_id),
            )

            equipe_id = int(equipe_id)

            if not job:
                return resposta_erro(
                    "Job não encontrado.",
                    404,
                )

            if job.status != "Aguardando Produção":
                return resposta_erro(
                    "Este Job já foi assumido por uma equipe "
                    "ou concluído.",
                    409,
                )

            if equipe_id not in equipes_do_usuario(
                id_funcionario
            ):
                return resposta_erro(
                    "Você só pode escolher uma equipe da qual participa.",
                    403,
                )

            material = None

            if material_id not in (None, ""):

                material = db_session.get(
                    Material,
                    int(material_id),
                )

                if not material:
                    return resposta_erro(
                        "Material não encontrado.",
                        404,
                    )

            produto = Produto(
                fk_id_job=job.id_job,
                descricao=descricao,
                quantidade_planejada=str(quantidade),
                formato=formato,
            )

            db_session.add(produto)
            db_session.flush()

            db_session.add(
                ProdutoEquipe(
                    fk_id_produto=produto.id_produto,
                    fk_id_equipe=equipe_id,
                )
            )

            if material:

                db_session.add(
                    MaterialProduto(
                        fk_id_material=material.id_material,
                        fk_id_produto=produto.id_produto,
                    )
                )

            # O Job deixa de aguardar quando a equipe assume.
            job.status = "Em Produção"

            db_session.commit()

            return jsonify({
                "mensagem": "Produto atribuído à equipe com sucesso!",
                "id_produto": produto.id_produto,
            }), 201

        except (TypeError, ValueError):
            db_session.rollback()

            return resposta_erro(
                "ID inválido."
            )

        except Exception:
            db_session.rollback()

            app.logger.exception(
                "Erro ao cadastrar produto."
            )

            return resposta_erro(
                "Erro ao cadastrar produto.",
                500,
            )

    pagina = pagina_valida(
        request.args.get("page", 1, type=int)
    )

    por_pagina = 3

    consulta = db_session.query(Produto)

    if not usuario_e_admin():

        ids = equipes_do_usuario(
            int(get_jwt_identity())
        )

        consulta = consulta.join(
            ProdutoEquipe,
            ProdutoEquipe.fk_id_produto
            == Produto.id_produto,
        ).filter(
            ProdutoEquipe.fk_id_equipe.in_(ids or [-1])
        )

    total = consulta.count()

    total_paginas = max(
        1,
        (total + por_pagina - 1) // por_pagina,
    )

    pagina = min(pagina, total_paginas)

    produtos = (
        consulta.order_by(
            Produto.id_produto.desc()
        )
        .offset((pagina - 1) * por_pagina)
        .limit(por_pagina)
        .all()
    )

    lista = []

    for produto in produtos:

        job = db_session.get(
            Job,
            produto.fk_id_job,
        )

        vinculo = db_session.query(
            ProdutoEquipe
        ).filter(
            ProdutoEquipe.fk_id_produto
            == produto.id_produto
        ).first()

        equipe = (
            db_session.get(
                Equipe,
                vinculo.fk_id_equipe,
            )
            if vinculo else None
        )

        materiais = (
            db_session.query(Material)
            .join(
                MaterialProduto,
                MaterialProduto.fk_id_material
                == Material.id_material,
            )
            .filter(
                MaterialProduto.fk_id_produto
                == produto.id_produto
            )
            .all()
        )

        imagens = (
            db_session.query(JobImagem)
            .filter(
                JobImagem.fk_id_job
                == produto.fk_id_job
            )
            .order_by(JobImagem.id_imagem.desc())
            .all()
        )

        lista.append({
            "id_produto": produto.id_produto,
            "fk_id_job": produto.fk_id_job,
            "descricao": produto.descricao,
            "quantidade_planejada": produto.quantidade_planejada,
            "formato": produto.formato,

            "nome_equipe": (
                equipe.nome_equipe
                if equipe else None
            ),

            "status_job": (
                job.status
                if job else None
            ),

            "fk_id_producao": produto.fk_id_producao,

            "materiais": [{
                "id_material": material.id_material,
                "codigo_material": material.codigo_material,
                "descricao_material": material.descricao_material,
                "unidade_medida": material.unidade_medida,
            } for material in materiais],

            "imagens_job": [
                serializar_imagem(imagem)
                for imagem in imagens
            ],
        })

    return jsonify({
        "produtos": lista,
        "current_page": pagina,
        "total_pages": total_paginas,
        "total_items": total,
    }), 200


# =========================================================
# MATERIAIS
# ADMINISTRADOR CADASTRA / FUNCIONÁRIO CONSULTA
# =========================================================

@app.route(
    "/material",
    methods=["GET", "POST"],
)
@jwt_required()
def api_material():

    if request.method == "POST":

        if not usuario_e_admin():
            return resposta_erro(
                "Somente administradores podem cadastrar materiais.",
                403,
            )

        dados = request.get_json(silent=True)

        if not isinstance(dados, dict):
            return resposta_erro(
                "Envie os dados do material em JSON."
            )

        descricao = (
            dados.get("descricao_material") or ""
        ).strip()

        unidade = (
            dados.get("unidade_medida") or ""
        ).strip()

        produto_id = dados.get(
            "fk_id_produto"
        )

        if not descricao or not unidade:
            return resposta_erro(
                "Descrição e unidade de medida são obrigatórias."
            )

        try:
            produto = None

            if produto_id not in (None, ""):

                produto = db_session.get(
                    Produto,
                    int(produto_id),
                )

                if not produto:
                    return resposta_erro(
                        "Produto vinculado não localizado.",
                        404,
                    )

            codigo = (
                f"MAT-{secrets.token_hex(3).upper()[:5]}"
            )

            novo_material = Material(
                codigo_material=codigo,
                descricao_material=descricao,
                unidade_medida=unidade,
            )

            db_session.add(novo_material)
            db_session.flush()

            if produto:

                db_session.add(
                    MaterialProduto(
                        fk_id_material=novo_material.id_material,
                        fk_id_produto=produto.id_produto,
                    )
                )

            db_session.commit()

            return jsonify({
                "mensagem": "Material cadastrado com sucesso!",
                "codigo_gerado": codigo,
                "id_material": novo_material.id_material,
            }), 201

        except (TypeError, ValueError):
            db_session.rollback()

            return resposta_erro(
                "ID do produto inválido."
            )

        except Exception:
            db_session.rollback()

            app.logger.exception(
                "Erro ao cadastrar material."
            )

            return resposta_erro(
                "Erro interno ao cadastrar material.",
                500,
            )

    pagina = pagina_valida(
        request.args.get("page", 1, type=int)
    )

    por_pagina = 3

    try:
        total = db_session.query(Material).count()

        total_paginas = max(
            1,
            (total + por_pagina - 1) // por_pagina,
        )

        pagina = min(pagina, total_paginas)

        materiais = (
            db_session.query(Material)
            .order_by(Material.id_material.desc())
            .offset((pagina - 1) * por_pagina)
            .limit(por_pagina)
            .all()
        )

        lista = []

        for material in materiais:

            produtos_vinculados = (
                db_session.query(Produto.id_produto)
                .join(
                    MaterialProduto,
                    MaterialProduto.fk_id_produto
                    == Produto.id_produto,
                )
                .filter(
                    MaterialProduto.fk_id_material
                    == material.id_material
                )
                .all()
            )

            lista.append({
                "id_material": material.id_material,

                "produtos_vinculados": [
                    linha[0]
                    for linha in produtos_vinculados
                ],

                "codigo_material": material.codigo_material,
                "descricao_material": material.descricao_material,
                "unidade_medida": material.unidade_medida,
            })

        return jsonify({
            "materiais": lista,
            "current_page": pagina,
            "total_pages": total_paginas,
            "total_items": total,
        }), 200

    except Exception:
        app.logger.exception(
            "Erro ao listar materiais."
        )

        return resposta_erro(
            "Erro interno ao listar materiais.",
            500,
        )


# =========================================================
# PRODUÇÃO
# FUNCIONÁRIO CADASTRA / ADMINISTRADOR CONSULTA
# =========================================================

@app.route(
    "/producao",
    methods=["GET", "POST"],
)
@jwt_required()
def api_producao():

    if request.method == "POST":

        if usuario_e_admin():
            return resposta_erro(
                "Administradores não podem cadastrar produção.",
                403,
            )

        dados = request.get_json(silent=True)

        if not isinstance(dados, dict):
            return resposta_erro(
                "Envie os dados da produção em JSON."
            )

        produto_id = dados.get("id_produto")

        data_inicio_env = (
            dados.get("data_producao") or ""
        ).strip()

        hora_inicio_env = (
            dados.get("hora_inicio_rodagem") or ""
        ).strip()

        data_fim_env = (
            dados.get("data_fim_rodagem") or ""
        ).strip()

        hora_fim_env = (
            dados.get("hora_fim_rodagem") or ""
        ).strip()

        material_perda = (
            dados.get("material_perda") or ""
        ).strip()

        quantidade = (
            dados.get("quantidade_produto") or ""
        ).strip()

        if not all((
            produto_id,
            data_inicio_env,
            hora_inicio_env,
            data_fim_env,
            hora_fim_env,
            material_perda,
            quantidade,
        )):
            return resposta_erro(
                "Selecione o produto e preencha todos os campos."
            )

        try:
            id_funcionario = int(
                get_jwt_identity()
            )

            produto = db_session.get(
                Produto,
                int(produto_id),
            )

            if not produto:
                return resposta_erro(
                    "Produto não encontrado.",
                    404,
                )

            vinculo = db_session.query(
                ProdutoEquipe
            ).filter(
                ProdutoEquipe.fk_id_produto
                == produto.id_produto
            ).first()

            ids_equipes = equipes_do_usuario(
                id_funcionario
            )

            if (
                not vinculo
                or vinculo.fk_id_equipe not in ids_equipes
            ):
                return resposta_erro(
                    "Você só pode registrar produtos da sua equipe.",
                    403,
                )

            if produto.fk_id_producao:
                return resposta_erro(
                    "Este produto já possui registro de produção.",
                    409,
                )

            data_producao_dt = datetime.strptime(
                data_inicio_env,
                "%Y-%m-%d",
            )

            hora_inicio = datetime.strptime(
                f"{data_inicio_env} {hora_inicio_env}",
                "%Y-%m-%d %H:%M",
            )

            hora_fim = datetime.strptime(
                f"{data_fim_env} {hora_fim_env}",
                "%Y-%m-%d %H:%M",
            )

            if hora_fim < hora_inicio:
                return resposta_erro(
                    "A data/hora final não pode ser anterior à inicial."
                )

            producao = Producao(
                fk_id_funcinario=id_funcionario,
                fk_id_equipe=vinculo.fk_id_equipe,
                data_producao=data_producao_dt,
                hora_inicio_rodagem=hora_inicio,
                hora_fim_rodagem=hora_fim,
                material_perda=material_perda,
                quantidade_produto=quantidade,
            )

            db_session.add(producao)
            db_session.flush()

            produto.fk_id_producao = producao.id_producao

            db_session.commit()

            return jsonify({
                "mensagem": "Produção cadastrada com sucesso!",
                "id_producao": producao.id_producao,
            }), 201

        except (TypeError, ValueError):
            db_session.rollback()

            return resposta_erro(
                "Produto, data ou horário inválido."
            )

        except Exception:
            db_session.rollback()

            app.logger.exception(
                "Erro ao cadastrar produção."
            )

            return resposta_erro(
                "Erro ao cadastrar produção.",
                500,
            )

    pagina = pagina_valida(
        request.args.get("page", 1, type=int)
    )

    consulta = db_session.query(Producao)

    if not usuario_e_admin():

        ids = equipes_do_usuario(
            int(get_jwt_identity())
        )

        consulta = consulta.filter(
            Producao.fk_id_equipe.in_(ids or [-1])
        )

    data_filtro = (
        request.args.get("data_producao") or ""
    ).strip()

    funcionario_filtro = (
        request.args.get("fk_id_funcinario") or ""
    ).strip()

    if data_filtro:

        try:
            datetime.strptime(
                data_filtro,
                "%Y-%m-%d",
            )

            consulta = consulta.filter(
                func.date(Producao.data_producao)
                == data_filtro
            )

        except ValueError:
            return resposta_erro("Data inválida.")

    if funcionario_filtro and usuario_e_admin():

        try:
            consulta = consulta.filter(
                Producao.fk_id_funcinario
                == int(funcionario_filtro)
            )

        except ValueError:
            return resposta_erro(
                "Funcionário inválido."
            )

    por_pagina = 3

    total = consulta.count()

    total_paginas = max(
        1,
        (total + por_pagina - 1) // por_pagina,
    )

    pagina = min(pagina, total_paginas)

    registros = (
        consulta.order_by(
            Producao.id_producao.desc()
        )
        .offset((pagina - 1) * por_pagina)
        .limit(por_pagina)
        .all()
    )

    lista = []

    for registro in registros:

        produto = db_session.query(
            Produto
        ).filter(
            Produto.fk_id_producao
            == registro.id_producao
        ).first()

        equipe = (
            db_session.get(
                Equipe,
                registro.fk_id_equipe,
            )
            if registro.fk_id_equipe else None
        )

        funcionario = (
            db_session.get(
                Funcionario,
                registro.fk_id_funcinario,
            )
            if registro.fk_id_funcinario else None
        )

        pasta_imgs = os.path.join(
            UPLOAD_FOLDER,
            "producao",
            str(registro.id_producao),
        )

        imagens_salvas = (
            sorted(os.listdir(pasta_imgs), reverse=True)
            if os.path.isdir(pasta_imgs) else []
        )

        lista.append({
            "id_producao": registro.id_producao,
            "fk_id_funcinario": registro.fk_id_funcinario,

            "nome_funcionario": (
                funcionario.nome
                if funcionario else "—"
            ),

            "fk_id_equipe": registro.fk_id_equipe,

            "nome_equipe": (
                equipe.nome_equipe
                if equipe else "—"
            ),

            "id_produto": (
                produto.id_produto
                if produto else None
            ),

            "produto": (
                produto.descricao
                if produto else "—"
            ),

            "data_producao": (
                registro.data_producao.strftime("%Y-%m-%d")
                if registro.data_producao else None
            ),

            "data_fim_rodagem": (
                registro.hora_fim_rodagem.strftime("%Y-%m-%d")
                if registro.hora_fim_rodagem else None
            ),

            "hora_inicio_rodagem": (
                registro.hora_inicio_rodagem.strftime("%H:%M")
                if registro.hora_inicio_rodagem else None
            ),

            "hora_fim_rodagem": (
                registro.hora_fim_rodagem.strftime("%H:%M")
                if registro.hora_fim_rodagem else None
            ),

            "material_perda": registro.material_perda,
            "quantidade_produto": registro.quantidade_produto,
            "imagens": imagens_salvas,
        })

    return jsonify({
        "producao": lista,
        "current_page": pagina,
        "total_pages": total_paginas,
        "total_items": total,
    }), 200




# =========================================================
# TURNOS
# SOMENTE ADMINISTRADORES
# =========================================================

@app.route(
    "/turno",
    methods=["GET", "POST"],
)
@jwt_required()
@admin_required
def api_turno():

    if request.method == "POST":

        dados = request.get_json(silent=True)

        if not isinstance(dados, dict):
            return resposta_erro(
                "Envie os dados do turno em JSON."
            )

        nome_equipe = (
            dados.get("nome_equipe") or ""
        ).strip()

        hora_inicio_env = (
            dados.get("hora_inicio") or ""
        ).strip()

        hora_fim_env = (
            dados.get("hora_fim") or ""
        ).strip()

        if (
            not nome_equipe
            or not hora_inicio_env
            or not hora_fim_env
        ):
            return resposta_erro(
                "Nome da equipe e horários são obrigatórios."
            )

        try:
            hoje = datetime.now().strftime(
                "%Y-%m-%d"
            )

            hora_inicio = datetime.strptime(
                f"{hoje} {hora_inicio_env}",
                "%Y-%m-%d %H:%M",
            )

            hora_fim = datetime.strptime(
                f"{hoje} {hora_fim_env}",
                "%Y-%m-%d %H:%M",
            )

            if hora_fim < hora_inicio:
                return resposta_erro(
                    "O horário final não pode ser anterior ao inicial."
                )

            id_equipe = dados.get("fk_id_equipe")

            if id_equipe not in (None, ""):

                id_equipe = int(id_equipe)

                if not db_session.get(Equipe, id_equipe):
                    return resposta_erro(
                        "Equipe não encontrada.",
                        404,
                    )

            else:
                id_equipe = None

            turno = Turno(
                fk_id_equipe=id_equipe,
                nome_equipe=nome_equipe,
                hora_inicio=hora_inicio,
                hora_fim=hora_fim,
            )

            db_session.add(turno)
            db_session.commit()

            return jsonify({
                "mensagem": "Turno cadastrado com sucesso!",
                "id_turno": turno.id_turno,
            }), 201

        except (TypeError, ValueError):
            db_session.rollback()

            return resposta_erro(
                "ID de equipe ou horário inválido."
            )

        except Exception:
            db_session.rollback()

            app.logger.exception(
                "Erro ao cadastrar turno."
            )

            return resposta_erro(
                "Erro interno ao cadastrar turno.",
                500,
            )

    pagina = pagina_valida(
        request.args.get("page", 1, type=int)
    )

    por_pagina = 3

    try:
        total = db_session.query(Turno).count()

        total_paginas = max(
            1,
            (total + por_pagina - 1) // por_pagina,
        )

        pagina = min(pagina, total_paginas)

        turnos = (
            db_session.query(Turno)
            .order_by(Turno.id_turno.desc())
            .offset((pagina - 1) * por_pagina)
            .limit(por_pagina)
            .all()
        )

        lista = [{
            "id_turno": turno.id_turno,
            "fk_id_equipe": turno.fk_id_equipe,
            "nome_equipe": turno.nome_equipe,

            "hora_inicio": (
                turno.hora_inicio.strftime("%H:%M")
                if turno.hora_inicio else None
            ),

            "hora_fim": (
                turno.hora_fim.strftime("%H:%M")
                if turno.hora_fim else None
            ),
        } for turno in turnos]

        return jsonify({
            "turnos": lista,
            "current_page": pagina,
            "total_pages": total_paginas,
            "total_items": total,
        }), 200

    except Exception:
        app.logger.exception(
            "Erro ao listar turnos."
        )

        return resposta_erro(
            "Erro ao listar turnos.",
            500,
        )


# =========================================================
# DASHBOARD
# ADMINISTRADOR: TODAS AS EQUIPES
# FUNCIONÁRIO: SOMENTE A PRÓPRIA EQUIPE
# =========================================================

@app.route(
    "/dashboard/indicadores",
    methods=["GET"],
)
@jwt_required()
def api_dashboard_indicadores():

    try:
        diaria_query = (
            db_session.query(
                func.date(
                    Producao.data_producao
                ).label("data"),

                Equipe.nome_equipe.label("nome_equipe"),

                func.sum(
                    cast(
                        func.coalesce(
                            Producao.quantidade_produto,
                            "0",
                        ),
                        Integer,
                    )
                ).label("total_produzido"),
            )
            .select_from(Equipe)
            .join(
                Producao,
                Producao.fk_id_equipe
                == Equipe.id_equipe,
            )
        )

        semanal_query = (
            db_session.query(
                func.yearweek(
                    Producao.data_producao
                ).label("semana"),

                Equipe.nome_equipe.label("nome_equipe"),

                func.sum(
                    cast(
                        func.coalesce(
                            Producao.quantidade_produto,
                            "0",
                        ),
                        Integer,
                    )
                ).label("total_produzido"),
            )
            .select_from(Equipe)
            .join(
                Producao,
                Producao.fk_id_equipe
                == Equipe.id_equipe,
            )
        )

        mensal_query = (
            db_session.query(
                func.date_format(
                    Producao.data_producao,
                    "%Y-%m",
                ).label("mes"),

                Equipe.nome_equipe.label("nome_equipe"),

                func.sum(
                    cast(
                        func.coalesce(
                            Producao.quantidade_produto,
                            "0",
                        ),
                        Integer,
                    )
                ).label("total_produzido"),
            )
            .select_from(Equipe)
            .join(
                Producao,
                Producao.fk_id_equipe
                == Equipe.id_equipe,
            )
        )

        consulta_tempo = db_session.query(Producao)

        if not usuario_e_admin():

            ids = equipes_do_usuario(
                int(get_jwt_identity())
            )

            filtro = Producao.fk_id_equipe.in_(
                ids or [-1]
            )

            diaria_query = diaria_query.filter(filtro)
            semanal_query = semanal_query.filter(filtro)
            mensal_query = mensal_query.filter(filtro)

            consulta_tempo = consulta_tempo.filter(filtro)

        total_minutos = 0

        for registro in consulta_tempo.all():

            inicio = registro.hora_inicio_rodagem
            fim = registro.hora_fim_rodagem

            if inicio and fim:

                diferenca = (
                    fim - inicio
                ).total_seconds() / 60

                if diferenca >= 0:
                    total_minutos += diferenca

        diaria = diaria_query.group_by(
            func.date(Producao.data_producao),
            Equipe.id_equipe,
            Equipe.nome_equipe,
        ).order_by(
            func.date(
                Producao.data_producao
            ).desc()
        ).all()

        semanal = semanal_query.group_by(
            func.yearweek(Producao.data_producao),
            Equipe.id_equipe,
            Equipe.nome_equipe,
        ).order_by(
            func.yearweek(
                Producao.data_producao
            ).desc()
        ).all()

        mensal = mensal_query.group_by(
            func.date_format(
                Producao.data_producao,
                "%Y-%m",
            ),
            Equipe.id_equipe,
            Equipe.nome_equipe,
        ).order_by(
            func.date_format(
                Producao.data_producao,
                "%Y-%m",
            ).desc()
        ).all()

        horas = int(total_minutos // 60)
        minutos = int(total_minutos % 60)

        return jsonify({
            "indicadores": {
                "tempo_total_rodagem": (
                    f"{horas}h {minutos}min"
                ),

                "minutos_totais_operacionais": int(
                    total_minutos
                ),

                "comparativo_diario": [{
                    "data": (
                        item.data.strftime("%d/%m/%Y")
                        if item.data else None
                    ),
                    "equipe": item.nome_equipe,
                    "total_produzido": int(
                        item.total_produzido or 0
                    ),
                } for item in diaria],

                "comparativo_semanal": [{
                    "ano_semana": str(item.semana),
                    "equipe": item.nome_equipe,
                    "total_produzido": int(
                        item.total_produzido or 0
                    ),
                } for item in semanal],

                "comparativo_mensal": [{
                    "mes": item.mes,
                    "equipe": item.nome_equipe,
                    "total_produzido": int(
                        item.total_produzido or 0
                    ),
                } for item in mensal],
            }
        }), 200

    except Exception:
        app.logger.exception(
            "Erro ao gerar Dashboard."
        )

        return resposta_erro(
            "Erro ao gerar os indicadores.",
            500,
        )


# =========================================================
# UPLOAD DE DOCUMENTOS DOS PRODUTOS
# =========================================================

@app.route(
    "/produto/<int:id_produto>/upload",
    methods=["POST"],
)
@jwt_required()
def api_upload_os(id_produto):

    try:
        produto = db_session.get(
            Produto,
            id_produto,
        )

        if not produto:
            return resposta_erro(
                "Produto não encontrado.",
                404,
            )

        # Funcionário só envia documento para produto da sua equipe.
        if not usuario_e_admin():

            ids = equipes_do_usuario(
                int(get_jwt_identity())
            )

            vinculo = db_session.query(
                ProdutoEquipe
            ).filter(
                ProdutoEquipe.fk_id_produto == id_produto,
                ProdutoEquipe.fk_id_equipe.in_(ids or [-1]),
            ).first()

            if not vinculo:
                return resposta_erro(
                    "Você não tem acesso a este produto.",
                    403,
                )

        arquivo = request.files.get("arquivo")

        if not arquivo or not arquivo.filename:
            return resposta_erro(
                "Selecione um arquivo."
            )

        nome_original = os.path.basename(
            arquivo.filename.replace("\\", "/")
        )

        nome_seguro = secure_filename(nome_original)

        extensao = os.path.splitext(
            nome_seguro
        )[1].lower()

        if extensao not in EXTENSOES_DOCUMENTOS:
            return resposta_erro(
                "Use PDF, PNG, JPG ou JPEG."
            )

        pasta = os.path.join(
            UPLOAD_FOLDER,
            "produtos",
        )

        os.makedirs(pasta, exist_ok=True)

        nome_final = (
            f"produto_{id_produto}_"
            f"{secrets.token_hex(4)}_{nome_seguro}"
        )

        caminho = os.path.join(
            pasta,
            nome_final,
        )

        arquivo.save(caminho)

        produto.caminho_arquivo = os.path.join(
            "uploads",
            "produtos",
            nome_final,
        )

        db_session.commit()

        return jsonify({
            "mensagem": (
                "Documento do produto enviado com sucesso!"
            ),
            "caminho_salvo": produto.caminho_arquivo,
        }), 200

    except Exception:
        db_session.rollback()

        app.logger.exception(
            "Erro ao enviar documento do produto."
        )

        return resposta_erro(
            "Erro ao processar o upload.",
            500,
        )


# =========================================================
# EXECUÇÃO
# =========================================================

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True,
    )