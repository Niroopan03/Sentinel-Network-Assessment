# Lightweight smoke test: run after setting up the project in a disposable copy.
def test_database_module_imports():
    import database
    assert callable(database.init_db)
