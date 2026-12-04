def classify(value):
    try:
        if value > 10:
            return 'classification-large'
        return 'classification-small'
    except TypeError:
        return 'classification-invalid'

class Counter:
    def __init__(self, start=0):
        self.value = start
    def increment(self):
        self.value += 1
        return self.value

if __name__ == '__main__':
    print(classify(7))
