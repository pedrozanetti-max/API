from datetime import datetime

from sqlalchemy import (
    create_engine,
    Column,
    Integer,
    String,
    DateTime,
    ForeignKey,
    func,
    text,
    UniqueConstraint
)

from sqlalchemy.orm import (
    sessionmaker,
    declarative_base,
    scoped_session
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


# =========================================================
# CONFIGURAÇÃO DO BANCO DE DADOS
# =========================================================

USUARIO_BANCO = "root"
SENHA_BANCO = "senaisp"
HOST_BANCO = "localhost"
PORTA_BANCO = 3306
NOME_BANCO = "grafica_epa"

# Conecta ao servidor MySQL, sem selecionar um banco.
engine_servidor = create_engine(
    f"mysql+pymysql://{USUARIO_BANCO}:{SENHA_BANCO}"
    f"@{HOST_BANCO}:{PORTA_BANCO}/",
    pool_pre_ping=True
)

# Cria o banco caso ainda não exista.
with engine_servidor.connect() as conexao:
    conexao.execute(
        text(
            f"CREATE DATABASE IF NOT EXISTS {NOME_BANCO} "
            "CHARACTER SET utf8mb4 "
            "COLLATE utf8mb4_unicode_ci"
        )
    )
    conexao.commit()

engine_servidor.dispose()

# Conexão principal.
engine = create_engine(
    f"mysql+pymysql://{USUARIO_BANCO}:{SENHA_BANCO}"
    f"@{HOST_BANCO}:{PORTA_BANCO}/{NOME_BANCO}?charset=utf8mb4",
    pool_size=10,
    max_overflow=20,
    pool_pre_ping=True
)

Base = declarative_base()

db_session = scoped_session(
    sessionmaker(
        bind=engine,
        autoflush=True,
        autocommit=False
    )
)


# =========================================================
# FUNCIONÁRIOS
# =========================================================

class Funcionario(Base):
    __tablename__ = "funcionario"

    id_funcinario = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    nome = Column(
        String(100),
        nullable=False
    )

    cpf = Column(
        String(100),
        nullable=False
    )

    email = Column(
        String(100),
        nullable=False,
        unique=True
    )

    senha_hash = Column(
        String(255),
        nullable=False
    )

    perfil = Column(
        String(50),
        nullable=False,
        default="funcionario",
        server_default=text("'funcionario'")
    )

    data_cadastro = Column(
        DateTime,
        nullable=False,
        server_default=func.now()
    )

    def set_senha_hash(self, senha):
        self.senha_hash = generate_password_hash(senha)

    def check_password_hash(self, senha):
        return check_password_hash(
            self.senha_hash,
            senha
        )

    def serialize(self):
        return {
            "id_funcinario": self.id_funcinario,
            "nome": self.nome,
            "email": self.email,
            "cpf": self.cpf,
            "perfil": self.perfil,
            "data_cadastro": (
                self.data_cadastro.strftime("%d/%m/%Y %H:%M:%S")
                if self.data_cadastro else None
            )
        }


# =========================================================
# EQUIPES
# =========================================================

class Equipe(Base):
    __tablename__ = "equipe"

    id_equipe = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_func = Column(
        Integer,
        ForeignKey("funcionario.id_funcinario"),
        nullable=True
    )

    nome_equipe = Column(
        String(100),
        nullable=False
    )

    data_equipe = Column(
        DateTime,
        default=datetime.now,
        nullable=False
    )


# =========================================================
# MEMBROS DAS EQUIPES
# =========================================================

class MembroEquipe(Base):
    __tablename__ = "membros_equipe"

    id = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_equipe = Column(
        Integer,
        ForeignKey("equipe.id_equipe"),
        nullable=False
    )

    fk_id_func = Column(
        Integer,
        ForeignKey("funcionario.id_funcinario"),
        nullable=False
    )


# =========================================================
# JOBS (DEMANDAS / PEDIDOS)
# =========================================================

class Job(Base):
    __tablename__ = "job"

    id_job = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    descricao = Column(
        String(255),
        nullable=False
    )

    formato = Column(
        String(100),
        nullable=False,
        default="Padrão"
    )

    status = Column(
        String(50),
        nullable=False,
        default="Aguardando Produção"
    )

    data_criacao = Column(
        DateTime,
        nullable=False,
        default=datetime.now
    )


# =========================================================
# PRODUÇÃO
# =========================================================

class Producao(Base):
    __tablename__ = "producao"

    id_producao = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_funcinario = Column(
        Integer,
        ForeignKey("funcionario.id_funcinario"),
        nullable=True
    )

    fk_id_equipe = Column(
        Integer,
        ForeignKey("equipe.id_equipe"),
        nullable=True
    )

    data_producao = Column(
        DateTime,
        nullable=False,
        default=datetime.now
    )

    hora_inicio_rodagem = Column(
        DateTime,
        nullable=False,
        default=datetime.now
    )

    hora_fim_rodagem = Column(
        DateTime,
        nullable=False,
        default=datetime.now
    )

    material_perda = Column(
        String(50),
        nullable=False
    )

    quantidade_produto = Column(
        String(50),
        nullable=False
    )


# =========================================================
# PRODUTOS
# =========================================================

class Produto(Base):
    __tablename__ = "produto"

    id_produto = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    # Vínculo obrigatório com um Job.
    fk_id_job = Column(
        Integer,
        ForeignKey("job.id_job"),
        nullable=False
    )

    # Vínculo com a produção.
    fk_id_producao = Column(
        Integer,
        ForeignKey("producao.id_producao"),
        nullable=True
    )

    descricao = Column(
        String(100),
        nullable=False
    )

    quantidade_planejada = Column(
        String(100),
        nullable=False
    )

    formato = Column(
        String(100),
        nullable=False
    )

    data_producao = Column(
        DateTime,
        nullable=False,
        default=datetime.now
    )

    caminho_arquivo = Column(
        String(255),
        nullable=True
    )


# =========================================================
# MATERIAIS
# =========================================================

class Material(Base):
    __tablename__ = "material"

    id_material = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_produto = Column(
        Integer,
        ForeignKey("produto.id_produto"),
        nullable=True
    )

    codigo_material = Column(
        String(100),
        nullable=False
    )

    descricao_material = Column(
        String(100),
        nullable=False
    )

    unidade_medida = Column(
        String(100),
        nullable=False
    )


# =========================================================
# RELACIONAMENTO MATERIAL / PRODUTO
# =========================================================

class MaterialProduto(Base):
    __tablename__ = "material_produto"

    id_material_produto = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_material = Column(
        Integer,
        ForeignKey("material.id_material"),
        nullable=True
    )

    fk_id_produto = Column(
        Integer,
        ForeignKey("produto.id_produto"),
        nullable=True
    )


# =========================================================
# TURNOS
# =========================================================

class Turno(Base):
    __tablename__ = "turno"

    id_turno = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_equipe = Column(
        Integer,
        ForeignKey("equipe.id_equipe"),
        nullable=True
    )

    nome_equipe = Column(
        String(100),
        nullable=False
    )

    hora_inicio = Column(
        DateTime,
        nullable=False,
        default=datetime.now
    )

    hora_fim = Column(
        DateTime,
        nullable=False,
        default=datetime.now
    )


# =========================================================
# EQUIPE RESPONSÁVEL POR CADA PRODUTO
# =========================================================

class ProdutoEquipe(Base):
    __tablename__ = "produto_equipe"

    __table_args__ = (
        UniqueConstraint(
            "fk_id_produto",
            name="uq_produto_equipe_produto"
        ),
    )

    id_produto_equipe = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_produto = Column(
        Integer,
        ForeignKey("produto.id_produto"),
        nullable=False
    )

    fk_id_equipe = Column(
        Integer,
        ForeignKey("equipe.id_equipe"),
        nullable=False
    )


# =========================================================
# IMAGENS DOS JOBS
# =========================================================

class JobImagem(Base):
    __tablename__ = "job_imagem"

    id_imagem = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_job = Column(
        Integer,
        ForeignKey("job.id_job"),
        nullable=False
    )

    nome_arquivo = Column(
        String(255),
        nullable=False
    )

    nome_original = Column(
        String(255),
        nullable=False
    )

    data_upload = Column(
        DateTime,
        nullable=False,
        default=datetime.now
    )


# =========================================================
# CRIAÇÃO AUTOMÁTICA DAS TABELAS
# =========================================================

Base.metadata.create_all(bind=engine)

print("============================================")
print(" GRÁFICA EPA")
print(" Banco de dados conectado com sucesso!")
print(" Banco: grafica_epa")
print(" Tabelas verificadas/criadas!")
print(" Job e Produto configurados!")
print("============================================")