"""Database connector service using SQLAlchemy."""

from typing import Optional, Dict, Any
from sqlalchemy import create_engine, text, inspect
from sqlalchemy.engine import Engine


class DBConnector:
    """Abstracts connections to multiple database backends."""

    DRIVER_MAP = {
        "mysql": "mysql+pymysql://{user}:{pw}@{host}:{port}/{db}",
        "postgresql": "postgresql+psycopg2://{user}:{pw}@{host}:{port}/{db}",
        "mssql": "mssql+pyodbc://{user}:{pw}@{host}:{port}/{db}?driver=ODBC+Driver+17+for+SQL+Server",
        "sqlite": "sqlite:///{db}",
    }

    def __init__(self, connection_info: Dict[str, Any]):
        self.connection_info = connection_info
        self.engine: Optional[Engine] = None

    def build_url(self) -> str:
        db_type = self.connection_info["db_type"]
        template = self.DRIVER_MAP.get(db_type)
        if not template:
            raise ValueError(f"Unsupported database type: {db_type}")
        return template.format(
            user=self.connection_info.get("username", ""),
            pw=self.connection_info.get("password", ""),
            host=self.connection_info.get("host", "localhost"),
            port=self.connection_info.get("port", ""),
            db=self.connection_info.get("database", ""),
        )

    def connect(self) -> Engine:
        if self.engine is None:
            url = self.build_url()
            self.engine = create_engine(url, pool_pre_ping=True)
        return self.engine

    def get_schema(self) -> Dict[str, Any]:
        """Return table names and column metadata."""
        engine = self.connect()
        inspector = inspect(engine)
        schema = {}
        for table in inspector.get_table_names():
            columns = inspector.get_columns(table)
            schema[table] = [{"name": c["name"], "type": str(c["type"])} for c in columns]
        return schema

    def execute_query(self, sql: str) -> List[Dict[str, Any]]:
        """Execute a read-only query and return rows as dicts."""
        engine = self.connect()
        with engine.connect() as conn:
            result = conn.execute(text(sql))
            return [dict(row._mapping) for row in result]