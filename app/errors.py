class TimelineError(Exception):
    status_code = 400

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class NotFoundError(TimelineError):
    status_code = 404


class ConflictError(TimelineError):
    status_code = 409
