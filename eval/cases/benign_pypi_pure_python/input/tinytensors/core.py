class Tensor:
    def __init__(self, data):
        self.data = data

def zeros(shape):
    return Tensor([0] * (shape if isinstance(shape, int) else shape[0]))

def ones(shape):
    return Tensor([1] * (shape if isinstance(shape, int) else shape[0]))
